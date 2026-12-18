#!/usr/bin/env node
'use strict';

const { execFile } = require('child_process');
const { findInstall, isRunning, pidAlive, sleep, permissionHint } = require('../src/session');
const patcher = require('../src/patcher');
const { launch, EXIT } = require('../src/launch');
const startup = require('../src/startup');
const { findTor } = require('../src/tor');
const { resolveList, evaluate } = require('../src/supported');
const pkg = require('../package.json');

const HELP = `Detour ${pkg.version}
Your friendly Tor patch for Session.

Usage
  detour <command> [options]

Commands
  install      Patch Session and start it through Tor at every login
  launch       Start Session through Tor (re-applies the patch after a Session update)
  status       Show the state of Session, the patch and Tor
  uninstall    Restore the original Session and remove the login item

Options
  --session-dir DIR    Session install directory (default: auto-detect)
  --socks HOST:PORT    Tor SOCKS address (default: 127.0.0.1:9050, then 127.0.0.1:9150)
  --tor-path FILE      tor binary to start when no Tor is running
  --no-update          Do not update Detour automatically
  --force              install: patch even if the compatibility check fails (unsafe)
  -v, --version        Print the version
  -h, --help           Print this help

Exit codes
  0 ok   1 Session already running   2 patch failed   3 Tor not ready   4 other error

Documentation: ${pkg.homepage}
`;

function parse(argv) {
  const opts = { _: [] };
  const valued = { '--session-dir': 'sessionDir', '--socks': 'socks', '--tor-path': 'torPath', '--wait-pid': 'waitPid', '--installer': 'installer', '--session-version': 'sessionVersion',
    '--kind': 'kind', '--backup-from': 'backupFrom', '--list-file': 'listFile' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (valued[a]) {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      opts[valued[a]] = argv[++i];
    } else if (a === '--force') opts.force = true;
    else if (a === '--boot') opts.boot = true;
    else if (a === '--no-update') opts.noUpdate = true;
    else if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a.startsWith('-')) throw new Error(`unknown option ${a}`);
    else opts._.push(a);
  }
  return opts;
}

const row = (label, value) => console.log(`  ${label.padEnd(14)}${value}`);

function showMessage(text) {
  if (process.platform === 'win32') {
    execFile('powershell.exe', ['-NoProfile', '-Command',
      `Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show(${JSON.stringify(text).replace(/\$/g, '`$')}, 'Detour') | Out-Null`],
    { windowsHide: true }, () => {});
  } else if (process.platform === 'darwin') {
    execFile('osascript', ['-e', `display notification ${JSON.stringify(text)} with title "Detour"`], () => {});
  } else {
    execFile('notify-send', ['Detour', text], () => {});
  }
}

async function uninstall(opts) {
  const install = findInstall(opts.sessionDir);
  if (opts.waitPid) {
    const pid = Number(opts.waitPid);
    for (let i = 0; i < 120 && pidAlive(pid); i++) await sleep(500);
  }
  for (let i = 0; ; i++) {
    if (!isRunning(install)) break;
    if (i >= 60) throw new Error('Session is still running. Close it (also from the system tray) and run "detour uninstall" again.');
    await sleep(500);
  }
  const st = patcher.status(install);
  if (st.patched) {
    for (let i = 0; ; i++) {
      try { patcher.restore(install); break; } catch (e) {
        if (i >= 20 || !['EBUSY', 'EPERM', 'EACCES'].includes(e.code)) throw e;
        await sleep(1000);
      }
    }
  } else {
    console.log('Session is not patched: nothing to restore.');
  }
  const removed = startup.uninstall();
  if (removed) console.log(`Removed the login item: ${removed}`);
  console.log('Done.');
  if (opts.waitPid) showMessage('Done, Detour has been removed from Session.');
}

async function main() {
  const opts = parse(process.argv.slice(2));
  const cmd = opts._[0];
  if (opts.version) return console.log(pkg.version);
  if (opts.help || !cmd) return console.log(HELP);

  switch (cmd) {
    case 'install': {
      const install = findInstall(opts.sessionDir);
      if (isRunning(install)) throw new Error('Session is running. Close it (also from the system tray) and try again.');
      console.log(`Session found in ${install.dir}`);
      const tor = await findTor({ socks: opts.socks, seconds: 10 });
      if (!tor) console.log('note: Tor is not running right now, so a local copy of the list of verified versions is used.');
      const list = await resolveList({ proxy: tor, log: m => console.log(`note: ${m}`) });
      try {
        patcher.patch(install, { force: opts.force, list });
      } catch (e) {
        if (e.code === 'EACCES' || e.code === 'EPERM') {
          throw new Error(`no permission to modify ${install.resources}. ${permissionHint('"detour install"')}`);
        }
        throw e;
      }
      const support = evaluate(list, patcher.status(install).version);
      if (!support.supported) {
        console.log(`warning: Session ${support.version} is not verified yet. It will open locked (offline) until it is${support.recommended ? `, or until you install Session ${support.recommended}` : ''}.`);
      }
      console.log(`login item: ${startup.install(opts)}`);
      console.log('\nDone. Start Session with "detour launch", or log in again.');
      console.log('A purple onion next to the path indicator confirms that Session is connected through Tor.');
      return 0;
    }
    case 'uninstall':
      await uninstall(opts);
      return 0;
    case 'launch':
      return launch(opts);
    case 'update-session':
      return require('../src/session-update').updateSession(opts);
    case 'install-package':
      return require('../src/session-update').installPackage(opts);
    case 'status': {
      const install = findInstall(opts.sessionDir);
      const st = patcher.status(install);
      const tor = await findTor({ socks: opts.socks, seconds: 0 });
      const support = evaluate(await resolveList({ proxy: tor }), st.version);
      const loginItem = require('fs').existsSync(startup.targetFile());
      console.log(`Detour ${pkg.version}\n`);
      row('Session', `${st.version}, ${support.supported ? 'verified' : `NOT verified${support.recommended ? ` (latest verified: ${support.recommended})` : ''}`}`);
      row('Location', install.dir);
      row('Patch', st.patched
        ? `applied by Detour ${st.stamp ? st.stamp.tool : '(unknown version)'}${st.outdated ? ', outdated: it is refreshed at the next launch' : ''}`
        : 'not applied');
      row('Backup', st.backup === 'clean' ? 'original app.asar kept' : st.backup === 'none' ? 'none' : 'INVALID: reinstall Session before uninstalling');
      row('Tor', tor ? `running on ${tor.host}:${tor.port}` : 'not reachable');
      row('Login item', loginItem ? 'installed' : 'not installed');
      const copy = support.source === 'cache' ? `copy saved on ${String(support.listSavedAt || '').slice(0, 10) || 'an earlier run'}` : 'copy that came with this version';
      row('Version list', support.source === 'github' ? 'up to date (fetched through Tor)'
        : `${copy}${support.listError ? `; not updated: ${support.listError}` : ''}`);
      if (!st.patched) console.log('\nSession is NOT protected. Run "detour install".');
      else if (!support.supported) console.log('\nSession will open locked (offline) until a verified version is installed.');
      else if (!tor) console.log('\nSession is protected, but it stays offline until Tor is running.');
      else console.log('\nSession is protected: all of its traffic goes through Tor.');
      return 0;
    }
    default:
      throw new Error(`unknown command "${cmd}". Run "detour --help" for the list of commands.`);
  }
}

main().then(
  code => process.exit(code || 0),
  err => {
    console.error(`error: ${err.message}`);
    process.exit(EXIT.ERROR);
  },
);
