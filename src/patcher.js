'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { Archive, writePatched, unpackedSet } = require('./asar');
const { readFuses, version } = require('./session');
const pkg = require('../package.json');
const { CLI } = require('./paths');

const STAMP = '.detour.json';
const INJECTED = {
  'preload.js': "require('./tor-hook.js').install('renderer'",
  'ts/mains/main_node.js': "require('../../tor-hook.js')",
};
const HOOK_SRC = path.join(__dirname, 'tor-hook.js');

const LIBSESSION_NATIVE = [/^node_modules\/libsession_util_nodejs\//, /^ts\/webworker\/workers\/node\/libsession\/[0-9a-f]+\.node$/];
const KNOWN_NATIVE = [/^node_modules\/@img\/sharp-[^/]+\//, /^node_modules\/@signalapp\/sqlcipher\//, ...LIBSESSION_NATIVE];

const DIRECT_SOCKET = /\b(?:net|tls|dgram|http2)(?:_\d+)?(?:\.default)?\.(?:connect|createConnection|createSocket|createSecurePair)\s*\(/;
const RAW_MODULES = /require\(["'](?:node:)?(?:dgram|http2|undici|ws|websocket|quic)["']\)/;
const WORKER_THREADS = /require\(["'](?:node:)?worker_threads["']\)/;
const DNS_MODULE = /require\(["'](?:node:)?dns(?:\/promises)?["']\)/;
const NETWORK_DEPS = ['undici', 'http2-wrapper', 'ws', 'websocket', 'socket.io-client', 'engine.io-client'];
const MAIN_PROCESS_DIRS = /^ts\/(?:mains|node|updater)\//;
const GLOBAL_FETCH = /(?:^|[^.\w$])fetch\s*\(/m;

const isMacBundle = install => process.platform === 'darwin' && /\.app$/i.test(install.dir);
const isPatched = archive => archive.has(STAMP) || archive.has('tor-hook.js');

function check(asarPath, fuseBinary) {
  const problems = [];
  const warnings = [];
  const a = new Archive(asarPath);
  const ver = version(a);

  if (isPatched(a)) problems.push('archive is already patched (check needs the clean original)');

  for (const f of ['package.json', 'preload.js', 'ts/mains/main_node.js', 'ts/session/utils/InsecureNodeFetch.js']) {
    if (!a.has(f)) problems.push(`missing expected file: ${f}`);
  }
  if (a.has('ts/mains/main_node.js') && !/^"use strict";\r?\n/.test(a.read('ts/mains/main_node.js').toString('utf8'))) {
    problems.push('ts/mains/main_node.js does not start with "use strict"; (injection point moved)');
  }
  if (a.has('ts/session/utils/InsecureNodeFetch.js') &&
      !a.read('ts/session/utils/InsecureNodeFetch.js').toString('utf8').includes('require("node-fetch")')) {
    problems.push('InsecureNodeFetch.js no longer uses node-fetch (network layer changed)');
  }

  for (const { path: p, entry } of a.files()) {
    if (!p.endsWith('.js') || p.startsWith('node_modules/') || entry.unpacked) continue;
    const src = a.read(p).toString('utf8');
    if (DIRECT_SOCKET.test(src)) problems.push(`direct socket API used in ${p}`);
    if (RAW_MODULES.test(src)) problems.push(`raw network module required in ${p}`);
    if (MAIN_PROCESS_DIRS.test(p) && GLOBAL_FETCH.test(src)) problems.push(`global fetch() in main-process file ${p}`);
    if (WORKER_THREADS.test(src)) problems.push(`worker thread started from ${p} (the Tor hook does not cover worker threads)`);
    if (DNS_MODULE.test(src)) warnings.push(`${p} uses the dns module: its lookups are blocked, so a feature may not work`);
  }

  const deps = Object.keys(JSON.parse(a.read('package.json').toString('utf8')).dependencies || {});
  for (const d of NETWORK_DEPS) if (deps.includes(d)) problems.push(`new network dependency: ${d}`);

  for (const { path: p } of a.files()) {
    if (!p.endsWith('.node')) continue;
    if (!KNOWN_NATIVE.some(r => r.test(p))) { problems.push(`unknown native module: ${p}`); continue; }
    if (LIBSESSION_NATIVE.some(r => r.test(p)) && process.platform === 'win32') {
      const bin = a.read(p).toString('latin1').toLowerCase();
      for (const dll of ['ws2_32.dll', 'winhttp.dll', 'wininet.dll']) {
        if (bin.includes(dll)) problems.push(`libsession native module now imports ${dll}`);
      }
    }
  }

  if (fuseBinary && fs.existsSync(fuseBinary)) {
    const fuses = readFuses(fuseBinary);
    if (!fuses) warnings.push('could not read Electron fuses');
    else {
      if (fuses.EnableEmbeddedAsarIntegrityValidation === 'enabled') {
        problems.push('Electron asar integrity validation is enabled: a modified app.asar would not load');
      }
      if (fuses.OnlyLoadAppFromAsar === 'enabled') warnings.push('OnlyLoadAppFromAsar fuse is enabled (harmless for this patch)');
    }
  }

  return { ok: problems.length === 0, version: ver, problems, warnings };
}

const UI_PATCHES = [
  {
    id: 'tor-hop',
    name: 'Tor hop in the onion path dialog',
    file: 'ts/components/dialog/OnionStatusPathDialog.js',
    edits: [
      {
        find: /(return \[\{\s*label: \(0, localeTools_1\.tr\)\('you'\)\s*\}, )(\.\.\.onionPath\.map\()/,
        replace: `$1...(globalThis.__detourTorHop ? [{ label: 'Tor', torHop: true }] : []), $2`,
      },
      {
        find: /(\(_, index\) => [\w$.]+\.jsx\(OnionNodeStatusLight, \{\s*glowing: index === glowingIndex)(\s*\})/,
        replace: "$1,\n        torRole: index === 0 ? 'you' : _ && _.torHop ? 'tor' : 'node'$2",
      },
      {
        find: /(const OnionNodeStatusLight = props => \{[\s\S]*?color: )'var\(--button-path-default-color\)'/,
        replace: "$1typeof globalThis.__detourDotColor === 'function' ? globalThis.__detourDotColor(props.torRole) : 'var(--button-path-default-color)'",
      },
    ],
  },
  {
    id: 'tor-hop-offline',
    name: 'onion path dialog while Tor is down',
    file: 'ts/components/dialog/OnionStatusPathDialog.js',
    edits: [
      {
        find: /(if \(onionPath\.length === 0\) \{\s*return )\[\];/,
        replace: "$1typeof globalThis.__detourTorDown === 'function' && globalThis.__detourTorDown() ? [{ label: (0, localeTools_1.tr)('you') }, " +
          "{ label: 'Tor', torHop: true }, { label: (0, localeTools_1.tr)('onionRoutingPathDestination') }] : [];",
      },
      {
        find: /if \(!isOnline \|\| !nodes \|\|/,
        replace: "if ((!isOnline && !(typeof globalThis.__detourTorDown === 'function' && globalThis.__detourTorDown())) || !nodes ||",
      },
    ],
  },
  {
    id: 'session-updater-off',
    name: "Session's own update checks",
    file: 'ts/updater/updater.js',
    find: /(async function checkForUpdates\([^)]*\) \{)/,
    replace: '$1\n  return false;',
  },
];

function mainInjection() {
  return `
(function sessionTor() {
  const fs = require('fs');
  const path = require('path');
  const { spawn } = require('child_process');
  const { app, ipcMain, shell, BrowserWindow } = require('electron');
  const stamp = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '.detour.json'), 'utf8'));
  let support = null;
  try { support = JSON.parse(process.env.SESSION_TOR_SUPPORT || 'null'); } catch (_) { }
  if (!support || support.version !== stamp.sessionVersion) {
    const list = stamp.support || { supported: [] };
    support = { version: stamp.sessionVersion, supported: list.supported.includes(stamp.sessionVersion), recommended: list.recommended || null, source: 'patch' };
  }
  process.env.SESSION_TOR_SUPPORT = JSON.stringify(support);
  process.env.SESSION_TOR_LOCKED = support.supported ? '0' : '1';
  process.env.SESSION_TOR_TOOL = JSON.stringify({
    version: stamp.tool,
    project: (stamp.urls && stamp.urls.project) || null,
    updaterOff: (stamp.tweaks || []).includes('session-updater-off'),
  });

  const torHook = require('../../tor-hook.js');
  torHook.install('main');
  const p = torHook.proxyAddr();
  const chromiumProxy = support.supported
    ? (process.env.SESSION_TOR_CHROMIUM_PROXY || ('socks5://' + p.host + ':' + p.port))
    : 'socks5://127.0.0.1:9';
  app.commandLine.appendSwitch('proxy-server', chromiumProxy);

  const quit = () => { app.quit(); setTimeout(() => app.exit(0), 5000); };
  const runCli = args => new Promise((resolve, reject) => {
    if (!fs.existsSync(stamp.uninstall.node) || !fs.existsSync(stamp.uninstall.cli)) {
      return reject(new Error('Detour was moved or removed. Run "detour install" again from a terminal.'));
    }
    const child = spawn(stamp.uninstall.node, args, { detached: true, stdio: 'ignore', windowsHide: true });
    child.once('error', reject);
    child.once('spawn', () => { child.unref(); resolve(); });
  });
  ipcMain.on('detour:action', (e, action) => {
    if (action === 'quit') quit();
    if (action === 'download') {
      shell.openExternal(support.recommended
        ? 'https://github.com/session-foundation/session-desktop/releases/tag/v' + support.recommended
        : 'https://github.com/session-foundation/session-desktop/releases');
    }
    if (action === 'uninstall' && stamp.uninstall) {
      const args = [stamp.uninstall.cli, 'uninstall', '--wait-pid', String(process.pid)];
      if (stamp.uninstall.sessionDir) args.push('--session-dir', stamp.uninstall.sessionDir);
      runCli(args).then(quit, err => {
        try { e.sender.send('detour:action-failed', { action, error: err.message }); } catch (_) { }
      });
    }
    if (action === 'open-project' && stamp.urls && String(stamp.urls.project || '').startsWith('https://github.com/')) {
      shell.openExternal(stamp.urls.project);
    }
    if (action === 'open-session-release' && sessionUpdate) {
      shell.openExternal('https://github.com/session-foundation/session-desktop/releases/tag/v' + sessionUpdate.version);
    }
  });

  let sessionUpdate = null;
  try {
    const pre = JSON.parse(process.env.SESSION_TOR_SESSION_UPDATE || 'null');
    if (pre && pre.newer && pre.current === app.getVersion()) sessionUpdate = pre;
  } catch (_) { }
  let installing = false;
  let packageType = null;
  try { packageType = fs.readFileSync(path.join(process.resourcesPath, 'package-type'), 'utf8').trim(); } catch (_) { }
  const sendAll = (channel, data) => BrowserWindow.getAllWindows().forEach(w => {
    try { w.webContents.send(channel, data); } catch (_) { }
  });
  const installedSchema = () => {
    try { return torHook.schemaSteps(fs.readFileSync(path.join(__dirname, '..', 'node', 'migration', 'sessionMigrations.js'), 'utf8')); } catch (_) { return null; }
  };
  const checkSessionUpdates = async () => {
    try {
      const info = await torHook.checkSessionUpdate({
        current: app.getVersion(),
        packageType,
        supportedUrl: stamp.urls && stamp.urls.supported,
        fallbackList: stamp.support,
      });
      if (info && info.newer) {
        sessionUpdate = info;
        sendAll('detour:session-update', info);
      }
    } catch (_) { }
  };
  if (support.supported) {
    app.whenReady().then(() => {
      if (!sessionUpdate) setTimeout(checkSessionUpdates, 1000);
      setInterval(checkSessionUpdates, 30 * 60 * 1000);
    });
  }
  ipcMain.handle('detour:get-session-update', () => sessionUpdate);
  ipcMain.on('detour:install-session', async (_e, mode) => {
    if (installing || !stamp.uninstall) return;
    const progress = data => sendAll('detour:install-progress', data);
    let version;
    let installer = null;
    if (mode === 'compatible') {
      if (support.supported || !support.recommended) return;
      version = support.recommended;
    } else {
      if (!sessionUpdate || !sessionUpdate.supported) return;
      version = sessionUpdate.version;
      installer = sessionUpdate.installer;
    }
    installing = true;
    try {
      progress({ stage: 'check' });
      let backupFrom = null;
      if (torHook.compareVersions(version, app.getVersion()) < 0) {
        const d = await torHook.checkDowngrade({ installedSchema: installedSchema(), target: version });
        if (!d.ok) throw new Error('Session ' + version + ' cannot be installed safely: ' + d.reason);
        backupFrom = app.getPath('userData');
      }
      if (!installer) installer = await torHook.resolveInstaller(version, { packageType });
      if (!installer) throw new Error('automatic installation is not available on this system, use the manual download');
      let last = -1;
      const file = await torHook.downloadInstaller(installer, path.join(app.getPath('temp'), 'detour'), (got, total) => {
        if (got < 0) return progress({ stage: 'verify' });
        const pct = Math.floor((got * 100) / total);
        if (pct !== last) {
          last = pct;
          progress({ stage: 'download', pct });
        }
      });
      progress({ stage: 'closing' });
      const args = [stamp.uninstall.cli, 'update-session', '--installer', file, '--kind', installer.kind,
        '--session-version', version, '--wait-pid', String(process.pid)];
      if (backupFrom) args.push('--backup-from', backupFrom);
      if (stamp.uninstall.sessionDir) args.push('--session-dir', stamp.uninstall.sessionDir);
      await runCli(args);
      quit();
    } catch (e) {
      installing = false;
      progress({ stage: 'error', error: e.message });
    }
  });
  app.commandLine.appendSwitch('proxy-bypass-list', '<-loopback>');
  app.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND , EXCLUDE ' + p.host);
  app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'disable_non_proxied_udp');
  app.on('web-contents-created', (_e, wc) => {
    try { wc.setWebRTCIPHandlingPolicy('disable_non_proxied_udp'); } catch (_) { }
  });
})();
`;
}

function buildId() {
  return require('crypto').createHash('sha256')
    .update(fs.readFileSync(HOOK_SRC))
    .update(mainInjection())
    .update(JSON.stringify(UI_PATCHES.map(u => [u.file, (u.edits || [u]).map(e => [String(e.find), e.replace])])))
    .digest('hex').slice(0, 16);
}

function status(install) {
  const a = new Archive(install.asar);
  const patched = isPatched(a);
  let stamp = null;
  if (patched) {
    try { stamp = JSON.parse(a.read(STAMP).toString('utf8')); } catch { }
  }
  const backupOk = fs.existsSync(install.backup) && !isPatched(new Archive(install.backup));
  return {
    version: patched && stamp ? stamp.sessionVersion : version(a),
    patched,
    stamp,
    outdated: patched && (!stamp || stamp.tool !== pkg.version || stamp.build !== buildId()),
    backup: fs.existsSync(install.backup) ? (backupOk ? 'clean' : 'INVALID (patched)') : 'none',
  };
}

function patch(install, { force = false, log = console.log, list = null } = {}) {
  const current = new Archive(install.asar);
  if (!isPatched(current)) {
    fs.copyFileSync(install.asar, install.backup);
    log(`backup: ${install.backup}`);
  } else {
    if (!fs.existsSync(install.backup) || isPatched(new Archive(install.backup))) {
      throw new Error('app.asar is patched but there is no clean backup; reinstall Session');
    }
    log('already patched: rebuilding from the clean backup');
  }

  const result = check(install.backup, install.fuseBinary);
  for (const w of result.warnings) log(`warning: ${w}`);
  if (!result.ok) {
    const msg = `Session ${result.version} failed the compatibility check:\n  - ${result.problems.join('\n  - ')}`;
    if (!force) throw new Error(`${msg}\nNot patching (a partial patch could leak your IP). Use --force only if you have reviewed this.`);
    log(`${msg}\n--force given: patching anyway`);
  }

  const clean = new Archive(install.backup);
  const preload = clean.read('preload.js').toString('utf8');
  const main = clean.read('ts/mains/main_node.js').toString('utf8');
  const changes = {
    'tor-hook.js': fs.readFileSync(HOOK_SRC),
    'preload.js': `require('./tor-hook.js').install('renderer', { ui: true });\n${preload}`,
    'ts/mains/main_node.js': main.replace(/^"use strict";\r?\n/, m => m + mainInjection()),
    [STAMP]: JSON.stringify({
      tool: pkg.version,
      build: buildId(),
      sessionVersion: result.version,
      patchedAt: new Date().toISOString(),
      support: list ? { supported: list.supported, recommended: list.recommended || null } : { supported: [] },
      uninstall: { node: process.execPath, cli: CLI, sessionDir: install.dir },
      urls: { supported: pkg.supportedVersionsUrl, project: pkg.repository.url.replace(/^git\+/, '').replace(/\.git$/, '') },
    }, null, 2),
  };
  if (!changes['ts/mains/main_node.js'].includes(INJECTED['ts/mains/main_node.js'])) throw new Error('could not inject into main_node.js');

  const tweaks = [];
  for (const ui of UI_PATCHES) {
    if (!clean.has(ui.file)) { log(`warning: UI tweak "${ui.name}" skipped (${ui.file} not found)`); continue; }
    const src = changes[ui.file] !== undefined ? String(changes[ui.file]) : clean.read(ui.file).toString('utf8');
    let out = src;
    let ok = true;
    for (const edit of ui.edits || [{ find: ui.find, replace: ui.replace }]) {
      const next = out.replace(edit.find, edit.replace);
      if (next === out) { ok = false; break; }
      out = next;
    }
    if (!ok) { log(`warning: UI tweak "${ui.name}" skipped (code changed in this Session version)`); continue; }
    changes[ui.file] = out;
    tweaks.push(ui.id);
  }
  changes[STAMP] = JSON.stringify({ ...JSON.parse(changes[STAMP]), tweaks }, null, 2);

  writePatched(install.backup, install.asar, changes);

  const after = new Archive(install.asar);
  if (unpackedSet(after.header).join('\n') !== unpackedSet(clean.header).join('\n')) {
    fs.copyFileSync(install.backup, install.asar);
    throw new Error('self-check failed (unpacked files changed); original restored');
  }
  for (const f of Object.keys(INJECTED)) {
    if (!after.read(f).toString('utf8').includes(INJECTED[f])) {
      fs.copyFileSync(install.backup, install.asar);
      throw new Error(`self-check failed (${f}); original restored`);
    }
  }

  if (isMacBundle(install)) {
    log('re-signing the app bundle ad hoc (modifying it broke the original signature)');
    execFileSync('codesign', ['--force', '--deep', '--sign', '-', install.dir], { stdio: 'inherit' });
  }
  log(`patched Session ${result.version}`);
  return result;
}

function restore(install, { log = console.log } = {}) {
  if (!fs.existsSync(install.backup)) throw new Error(`no backup at ${install.backup}`);
  if (isPatched(new Archive(install.backup))) throw new Error('backup is itself patched; reinstall Session instead');
  fs.copyFileSync(install.backup, install.asar);
  fs.rmSync(install.backup);
  if (isMacBundle(install)) {
    execFileSync('codesign', ['--force', '--deep', '--sign', '-', install.dir], { stdio: 'inherit' });
  }
  log('original app.asar restored');
}

module.exports = { check, patch, restore, status, isPatched, mainInjection, STAMP, UI_PATCHES };
