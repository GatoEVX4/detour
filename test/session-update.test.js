'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const asar = () => import('@electron/asar');
const { checkSessionUpdate, downloadInstaller, parseLatestYml, pickInstaller, resolveInstaller, checkDowngrade, schemaSteps } = require('../src/tor-hook');
const { updateSession, installWindows, installMac, installLinuxAsRoot } = require('../src/session-update');

const YML = `version: 1.19.2
files:
  - url: session-desktop-win-x64-1.19.2.exe
    sha512: abc==
    size: 128029904
path: session-desktop-win-x64-1.19.2.exe
sha512: abc==
releaseNotes: |
  <h1>Session</h1>
releaseDate: '2026-12-17T00:00:00.000Z'
`;

function fakeFetch(map) {
  return async url => {
    if (!(url in map)) throw new Error(`HTTP 404 ${url}`);
    return Buffer.from(map[url]);
  };
}

const BASE = 'https://github.com/session-foundation/session-desktop/releases';
const LIST = 'https://raw.githubusercontent.com/x/y/main/supported-versions.json';

test('parseLatestYml', () => {
  const y = parseLatestYml(YML);
  assert.strictEqual(y.version, '1.19.2');
  assert.strictEqual(y.path, 'session-desktop-win-x64-1.19.2.exe');
  assert.strictEqual(y.sha512, 'abc==');
  assert.deepStrictEqual(y.files, [{ url: 'session-desktop-win-x64-1.19.2.exe', sha512: 'abc==', size: 128029904 }]);
});

test('newer and supported: installer offered on Windows', async () => {
  const fetch = fakeFetch({ [`${BASE}/latest/download/latest.yml`]: YML, [LIST]: JSON.stringify({ supported: ['1.19.1', '1.19.2'] }) });
  const r = await checkSessionUpdate({ current: '1.19.1', platform: 'win32', supportedUrl: LIST, fetch });
  assert.deepStrictEqual(r, {
    newer: true, version: '1.19.2', current: '1.19.1', supported: true,
    installer: { url: `${BASE}/download/v1.19.2/session-desktop-win-x64-1.19.2.exe`, name: 'session-desktop-win-x64-1.19.2.exe', sha512: 'abc==', size: 128029904, kind: 'nsis' },
  });
});

test('newer but not in the list: not supported', async () => {
  const fetch = fakeFetch({ [`${BASE}/latest/download/latest.yml`]: YML, [LIST]: JSON.stringify({ supported: ['1.19.1'] }) });
  const r = await checkSessionUpdate({ current: '1.19.1', platform: 'win32', supportedUrl: LIST, fetch });
  assert.strictEqual(r.newer, true);
  assert.strictEqual(r.supported, false);
});

test('list unreachable: falls back to the list stored in the patch', async () => {
  const fetch = fakeFetch({ [`${BASE}/latest/download/latest.yml`]: YML });
  const r = await checkSessionUpdate({ current: '1.19.1', platform: 'win32', supportedUrl: LIST, fallbackList: { supported: ['1.19.2'] }, fetch });
  assert.strictEqual(r.supported, true);
});

test('same version: nothing to do', async () => {
  const fetch = fakeFetch({ [`${BASE}/latest/download/latest.yml`]: YML });
  assert.strictEqual((await checkSessionUpdate({ current: '1.19.2', platform: 'win32', fetch })).newer, false);
  assert.strictEqual((await checkSessionUpdate({ current: '1.20.0', platform: 'win32', fetch })).newer, false);
});

test('Linux: no automatic installer', async () => {
  const yml = YML.replace(/win-x64-1\.19\.2\.exe/g, 'linux-amd64-1.19.2.deb');
  const fetch = fakeFetch({ [`${BASE}/latest/download/latest-linux.yml`]: yml });
  const r = await checkSessionUpdate({ current: '1.19.1', platform: 'linux', fallbackList: { supported: ['1.19.2'] }, fetch });
  assert.strictEqual(r.supported, true);
  assert.strictEqual(r.installer, null);
});

test('downloadInstaller checks the SHA-512 from latest.yml', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-dl-'));
  try {
    const data = Buffer.from('installer bytes');
    const sha512 = crypto.createHash('sha512').update(data).digest('base64');
    const opts = [];
    const fetch = async (url, o) => { opts.push(o); return data; };
    const file = await downloadInstaller({ url: 'https://x/a.exe', name: 'a.exe', sha512 }, dir, null, fetch);
    assert.deepStrictEqual(fs.readFileSync(file), data);
    assert.strictEqual(opts[0].direct, undefined);
    await assert.rejects(downloadInstaller({ url: 'https://x/b.exe', name: 'b.exe', sha512: 'wrong' }, dir, null, fetch), /checksum mismatch/);
    assert.ok(!fs.existsSync(path.join(dir, 'b.exe')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

const resourcesOf = dir => (process.platform === 'darwin' ? path.join(dir, 'Contents', 'Resources') : path.join(dir, 'resources'));
const asarOf = dir => path.join(resourcesOf(dir), 'app.asar');

async function fakeSession(ver) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-sess-'));
  const src = path.join(dir, 'src');
  fs.mkdirSync(src);
  fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ version: ver }));
  fs.mkdirSync(resourcesOf(dir), { recursive: true });
  await (await asar()).createPackageWithOptions(src, asarOf(dir), {});
  return dir;
}

test('update-session (Windows): verified installer is run, then Session is relaunched with a notice', async () => {
  const dir = await fakeSession('1.19.1');
  const next = await fakeSession('1.19.2');
  const installer = path.join(dir, 'setup.exe');
  fs.writeFileSync(installer, 'x');
  const calls = [];
  delete process.env.SESSION_TOR_NOTICE;
  try {
    const code = await updateSession({ sessionDir: dir, installer, sessionVersion: '1.19.2', kind: 'nsis' }, {
      platform: 'win32',
      running: () => false,
      windows: f => installWindows(f, {
        verifySignature: () => { calls.push('verify'); return 'Valid'; },
        run: () => { calls.push('install'); fs.copyFileSync(asarOf(next), asarOf(dir)); },
      }),
      launch: o => { calls.push(['launch', o.noUpdate]); return 0; },
      log: () => {},
    });
    assert.strictEqual(code, 0);
    assert.deepStrictEqual(calls, ['verify', 'install', ['launch', true]]);
    assert.deepStrictEqual(JSON.parse(process.env.SESSION_TOR_NOTICE), { kind: 'session-updated', to: '1.19.2' });
    assert.ok(!fs.existsSync(installer));
  } finally {
    delete process.env.SESSION_TOR_NOTICE;
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    fs.rmSync(next, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('update-session (Windows): bad signature means no install, Session relaunched as before', async () => {
  const dir = await fakeSession('1.19.1');
  const installer = path.join(dir, 'setup.exe');
  fs.writeFileSync(installer, 'x');
  const calls = [];
  try {
    await updateSession({ sessionDir: dir, installer, sessionVersion: '1.19.2' }, {
      platform: 'win32',
      running: () => false,
      windows: f => installWindows(f, { verifySignature: () => 'signed by someone else (CN=Evil)', run: () => calls.push('install') }),
      launch: () => { calls.push('launch'); return 0; },
      log: () => {},
    });
    assert.deepStrictEqual(calls, ['launch']);
    const n = JSON.parse(process.env.SESSION_TOR_NOTICE);
    assert.strictEqual(n.kind, 'session-update-failed');
    assert.match(n.error, /someone else/);
  } finally {
    delete process.env.SESSION_TOR_NOTICE;
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('update-session: dispatches to the macOS and Linux installers and backs up the database first', async () => {
  for (const [platform, kind] of [['darwin', 'mac-zip'], ['linux', 'deb'], ['linux', 'rpm']]) {
    const dir = await fakeSession('1.19.2');
    const next = await fakeSession('1.19.1');
    const userData = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-ud-'));
    fs.mkdirSync(path.join(userData, 'sql'));
    fs.writeFileSync(path.join(userData, 'sql', 'db.sqlite'), 'db');
    fs.writeFileSync(path.join(userData, 'config.json'), '{"key":"k"}');
    const installer = path.join(dir, 'pkg');
    fs.writeFileSync(installer, 'x');
    const seen = [];
    const swap = () => fs.copyFileSync(asarOf(next), asarOf(dir));
    try {
      await updateSession({ sessionDir: dir, installer, sessionVersion: '1.19.1', kind, backupFrom: userData }, {
        platform,
        running: () => false,
        mac: (f, d) => { seen.push(['mac', d === dir]); swap(); },
        linux: (f, k, d) => { seen.push(['linux', k, d === dir]); swap(); },
        launch: () => 0,
        log: () => {},
      });
      assert.deepStrictEqual(seen, [platform === 'darwin' ? ['mac', true] : ['linux', kind, true]]);
      assert.strictEqual(JSON.parse(process.env.SESSION_TOR_NOTICE).kind, 'session-updated');
      const backup = fs.readdirSync(userData).find(n => n.startsWith('detour-backup-1.19.2-'));
      assert.ok(backup, 'database backup created');
      assert.strictEqual(fs.readFileSync(path.join(userData, backup, 'sql', 'db.sqlite'), 'utf8'), 'db');
      assert.strictEqual(fs.readFileSync(path.join(userData, backup, 'config.json'), 'utf8'), '{"key":"k"}');
    } finally {
      delete process.env.SESSION_TOR_NOTICE;
      for (const d of [dir, next, userData]) fs.rmSync(d, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }
});

test('installMac: verified app replaces the bundle; rejected app leaves it untouched', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-mac-'));
  try {
    const appDir = path.join(root, 'Session.app');
    fs.mkdirSync(appDir);
    fs.writeFileSync(path.join(appDir, 'v'), 'old');
    const extract = (zip, dir) => { fs.mkdirSync(path.join(dir, 'Session.app')); fs.writeFileSync(path.join(dir, 'Session.app', 'v'), 'new'); };
    const copy = (src, dst) => fs.cpSync(src, dst, { recursive: true });
    assert.throws(() => installMac('z.zip', appDir, { extract, copy, verify: () => { throw new Error('not notarized'); } }), /not notarized/);
    assert.strictEqual(fs.readFileSync(path.join(appDir, 'v'), 'utf8'), 'old');
    assert.throws(() => installMac('z.zip', appDir, { extract, verify: () => {}, copy: () => { throw new Error('disk full'); } }), /disk full/);
    assert.strictEqual(fs.readFileSync(path.join(appDir, 'v'), 'utf8'), 'old');
    installMac('z.zip', appDir, { extract, copy, verify: () => {} });
    assert.strictEqual(fs.readFileSync(path.join(appDir, 'v'), 'utf8'), 'new');
    assert.deepStrictEqual(fs.readdirSync(root), ['Session.app']);
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('Linux package commands match what electron-updater uses, downgrade-capable', () => {
  const runs = [];
  installLinuxAsRoot('/tmp/s.deb', 'deb', (cmd, args) => runs.push([cmd, ...args]));
  installLinuxAsRoot('/tmp/s.rpm', 'rpm', (cmd, args) => runs.push([cmd, ...args]));
  const failing = [];
  installLinuxAsRoot('/tmp/s.deb', 'deb', (cmd, args) => { failing.push([cmd, ...args]); if (cmd === 'dpkg') throw new Error('deps'); });
  assert.deepStrictEqual(runs, [['dpkg', '-i', '/tmp/s.deb'], ['rpm', '-Uvh', '--oldpackage', '--replacepkgs', '/tmp/s.rpm']]);
  assert.deepStrictEqual(failing, [['dpkg', '-i', '/tmp/s.deb'], ['apt-get', 'install', '-f', '-y']]);
  assert.throws(() => installLinuxAsRoot('/tmp/s.pkg', 'pacman', () => {}), /unsupported package type/);
});

const MAC_YML = `version: 1.19.1
files:
  - url: session-desktop-mac-arm64-1.19.1.zip
    sha512: a==
    size: 1
  - url: session-desktop-mac-arm64-1.19.1.dmg
    sha512: b==
    size: 2
  - url: session-desktop-mac-x64-1.19.1.zip
    sha512: c==
    size: 3
path: session-desktop-mac-arm64-1.19.1.zip
sha512: a==
`;
const LINUX_YML = `version: 1.19.1
files:
  - url: session-desktop-linux-x86_64-1.19.1.AppImage
    sha512: d==
    size: 4
  - url: session-desktop-linux-amd64-1.19.1.deb
    sha512: e==
    size: 5
  - url: session-desktop-linux-x86_64-1.19.1.rpm
    sha512: f==
    size: 6
path: session-desktop-linux-x86_64-1.19.1.AppImage
sha512: d==
`;

test('pickInstaller chooses the right file per OS, architecture and package type', () => {
  const mac = parseLatestYml(MAC_YML);
  const lin = parseLatestYml(LINUX_YML);
  assert.strictEqual(pickInstaller(mac, '1.19.1', { platform: 'darwin', arch: 'arm64' }).name, 'session-desktop-mac-arm64-1.19.1.zip');
  assert.strictEqual(pickInstaller(mac, '1.19.1', { platform: 'darwin', arch: 'x64' }).name, 'session-desktop-mac-x64-1.19.1.zip');
  assert.deepStrictEqual(pickInstaller(lin, '1.19.1', { platform: 'linux', packageType: 'deb' }), {
    url: `${BASE}/download/v1.19.1/session-desktop-linux-amd64-1.19.1.deb`, name: 'session-desktop-linux-amd64-1.19.1.deb', sha512: 'e==', size: 5, kind: 'deb',
  });
  assert.strictEqual(pickInstaller(lin, '1.19.1', { platform: 'linux', packageType: 'rpm' }).kind, 'rpm');
  assert.strictEqual(pickInstaller(lin, '1.19.1', { platform: 'linux', packageType: null }), null);
  assert.strictEqual(pickInstaller(lin, '1.19.1', { platform: 'linux', packageType: 'pacman' }), null);
});

test('resolveInstaller reads the latest.yml of that specific release', async () => {
  const fetch = fakeFetch({ [`${BASE}/download/v1.19.1/latest-linux.yml`]: LINUX_YML });
  const r = await resolveInstaller('1.19.1', { platform: 'linux', packageType: 'deb', fetch });
  assert.strictEqual(r.name, 'session-desktop-linux-amd64-1.19.1.deb');
});

test('downgrade safety: compares database schema steps', async () => {
  const src = n => `const LOKI_SCHEMA_VERSIONS = [\n${Array.from({ length: n }, (_, i) => `  updateToSessionSchemaVersion${i + 1},`).join('\n')}\n];`;
  assert.strictEqual(schemaSteps(src(58)), 58);
  const ts = n => `const LOKI_SCHEMA_VERSIONS: Array<(currentVersion: number, db: Database) => void | Promise<void>> =
  [
${Array.from({ length: n }, (_, i) => `  updateToSessionSchemaVersion${i + 1},`).join('\n')}
];`;
  assert.strictEqual(schemaSteps(ts(58)), 58);
  assert.strictEqual(schemaSteps('nothing here'), null);
  const url = 'https://raw.githubusercontent.com/session-foundation/session-desktop/v1.19.1/ts/node/migration/sessionMigrations.ts';
  assert.deepStrictEqual(await checkDowngrade({ installedSchema: 58, target: '1.19.1', fetch: fakeFetch({ [url]: src(58) }) }), { ok: true, installedSchema: 58, targetSchema: 58 });
  const older = await checkDowngrade({ installedSchema: 59, target: '1.19.1', fetch: fakeFetch({ [url]: src(58) }) });
  assert.strictEqual(older.ok, false);
  assert.match(older.reason, /already upgraded/);
  assert.strictEqual((await checkDowngrade({ installedSchema: 58, target: '1.19.1', fetch: fakeFetch({}) })).ok, false);
  assert.strictEqual((await checkDowngrade({ installedSchema: null, target: '1.19.1', fetch: fakeFetch({ [url]: src(58) }) })).ok, false);
});
