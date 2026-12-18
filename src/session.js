'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const BACKUP_SUFFIX = '.orig';

function candidates() {
  const home = os.homedir();
  switch (process.platform) {
    case 'win32': {
      const l = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
      return [
        path.join(l, 'Programs', 'Session'),
        path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Session'),
      ];
    }
    case 'darwin':
      return ['/Applications/Session.app', path.join(home, 'Applications', 'Session.app')];
    default:
      return ['/opt/Session', '/usr/lib/session-desktop', '/usr/lib/session'];
  }
}

function describe(dir) {
  let resources;
  let exe;
  let fuseBinary;
  if (process.platform === 'darwin') {
    resources = path.join(dir, 'Contents', 'Resources');
    exe = path.join(dir, 'Contents', 'MacOS', 'Session');
    fuseBinary = path.join(dir, 'Contents', 'Frameworks', 'Electron Framework.framework', 'Electron Framework');
  } else {
    resources = path.join(dir, 'resources');
    const names = process.platform === 'win32' ? ['Session.exe'] : ['session-desktop', 'session'];
    exe = names.map(n => path.join(dir, n)).find(p => fs.existsSync(p)) || path.join(dir, names[0]);
    fuseBinary = exe;
  }
  const asar = path.join(resources, 'app.asar');
  if (!fs.existsSync(asar)) return null;
  return { dir, resources, asar, backup: asar + BACKUP_SUFFIX, exe, fuseBinary };
}

function findInstall(explicitDir) {
  if (explicitDir) {
    const d = describe(path.resolve(explicitDir));
    if (!d) throw new Error(`no Session install (resources/app.asar) under ${explicitDir}`);
    return d;
  }
  for (const c of candidates()) {
    const d = describe(c);
    if (d) return d;
  }
  throw new Error(
    `Session Desktop not found. Looked in:\n  ${candidates().join('\n  ')}\n` +
    'Pass --session-dir <install dir>. (AppImage builds are read-only and not supported.)'
  );
}

const FUSE_SENTINEL = Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX');
const FUSE_NAMES = [
  'RunAsNode',
  'EnableCookieEncryption',
  'EnableNodeOptionsEnvironmentVariable',
  'EnableNodeCliInspectArguments',
  'EnableEmbeddedAsarIntegrityValidation',
  'OnlyLoadAppFromAsar',
  'LoadBrowserProcessSpecificV8Snapshot',
  'GrantFileProtocolExtraPrivileges',
];

function readFuses(binary) {
  const fd = fs.openSync(binary, 'r');
  try {
    const chunk = Buffer.alloc(16 * 1024 * 1024);
    const keep = FUSE_SENTINEL.length + 2 + 64;
    let carry = Buffer.alloc(0);
    let pos = 0;
    for (;;) {
      const n = fs.readSync(fd, chunk, 0, chunk.length, pos);
      if (n <= 0) return null;
      pos += n;
      const buf = Buffer.concat([carry, chunk.subarray(0, n)]);
      const i = buf.indexOf(FUSE_SENTINEL);
      if (i >= 0 && buf.length >= i + FUSE_SENTINEL.length + 2) {
        const count = buf[i + FUSE_SENTINEL.length + 1];
        const start = i + FUSE_SENTINEL.length + 2;
        if (buf.length < start + count) { carry = buf.subarray(i); continue; }
        const fuses = {};
        for (let k = 0; k < count; k++) {
          const ch = String.fromCharCode(buf[start + k]);
          fuses[FUSE_NAMES[k] || `fuse${k}`] = ch === '1' ? 'enabled' : ch === '0' ? 'disabled' : 'removed';
        }
        return fuses;
      }
      carry = buf.subarray(Math.max(0, buf.length - keep));
    }
  } finally {
    fs.closeSync(fd);
  }
}

function isRunning(install) {
  try {
    if (process.platform === 'win32') {
      const out = execFileSync('tasklist', ['/FI', `IMAGENAME eq ${path.basename(install.exe)}`, '/FO', 'CSV', '/NH'],
        { encoding: 'utf8', windowsHide: true });
      return out.toLowerCase().includes(path.basename(install.exe).toLowerCase());
    }
    execFileSync('pgrep', ['-f', install.exe], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function version(archive) {
  try {
    return JSON.parse(archive.read('package.json').toString('utf8')).version;
  } catch {
    return 'unknown';
  }
}

function permissionHint(command, platform = process.platform) {
  if (platform === 'win32') return `Run ${command} from an administrator terminal.`;
  if (platform === 'darwin') return `Allow your terminal under System Settings > Privacy & Security > App Management, then run ${command} again.`;
  return `Run ${command} with sudo.`;
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

function pidAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
}

module.exports = { findInstall, readFuses, isRunning, version, candidates, sleep, pidAlive, permissionHint };
