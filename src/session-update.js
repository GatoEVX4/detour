'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { findInstall, isRunning, sleep, pidAlive } = require('./session');
const { CLI, stateDir } = require('./paths');

const SESSION_SIGNER = /(^|,\s*)O=Session Technology Stiftung(,|$)/;
const SESSION_APPLE_ID = /origin=Developer ID Application: Session Technology Stiftung\b/;

function authenticodeStatus(file) {
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    `$s = Get-AuthenticodeSignature -LiteralPath '${file.replace(/'/g, "''")}'; "$($s.Status)|$($s.SignerCertificate.Subject)"`],
  { encoding: 'utf8', windowsHide: true }).trim();
  const [status, subject = ''] = out.split('|');
  if (status !== 'Valid') return status || 'unknown';
  return SESSION_SIGNER.test(subject) ? 'Valid' : `signed by someone else (${subject})`;
}

function installWindows(file, {
  verifySignature = authenticodeStatus,
  run = f => execFileSync(f, ['--updated', '/S'], { stdio: 'ignore', windowsHide: true, timeout: 10 * 60 * 1000 }),
} = {}) {
  const sig = verifySignature(file);
  if (sig !== 'Valid') throw new Error(`installer signature is not valid (${sig})`);
  run(file);
}

function verifyMacApp(app) {
  execFileSync('codesign', ['--verify', '--deep', '--strict', app], { stdio: 'pipe' });
  const r = spawnSync('spctl', ['-a', '-vv', '-t', 'exec', app], { encoding: 'utf8' });
  const out = `${r.stdout || ''}${r.stderr || ''}`;
  if (r.status !== 0 || !SESSION_APPLE_ID.test(out)) {
    throw new Error(`the app is not signed and notarized by Session Technology Stiftung (${out.trim()})`);
  }
}

function installMac(file, installDir, { verify = verifyMacApp, extract = (zip, dir) => execFileSync('ditto', ['-x', '-k', zip, dir]), copy = (src, dst) => execFileSync('ditto', [src, dst]) } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-mac-'));
  try {
    extract(file, tmp);
    const app = fs.readdirSync(tmp).find(n => n.endsWith('.app'));
    if (!app) throw new Error('no .app inside the downloaded archive');
    verify(path.join(tmp, app));
    const old = `${installDir}.detour-old`;
    fs.rmSync(old, { recursive: true, force: true });
    fs.renameSync(installDir, old);
    try {
      copy(path.join(tmp, app), installDir);
    } catch (e) {
      fs.rmSync(installDir, { recursive: true, force: true });
      fs.renameSync(old, installDir);
      throw e;
    }
    fs.rmSync(old, { recursive: true, force: true });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function hasCommand(cmd) {
  return spawnSync('sh', ['-c', `command -v ${cmd}`], { stdio: 'ignore' }).status === 0;
}

function installLinuxAsRoot(file, kind, run) {
  const exec = run || ((cmd, args) => {
    const r = spawnSync(cmd, args, { stdio: 'inherit' });
    if (r.status !== 0) throw new Error(`${cmd} ${args.join(' ')} failed`);
  });
  if (kind === 'deb') {
    try { exec('dpkg', ['-i', file]); } catch (e) { exec('apt-get', ['install', '-f', '-y']); }
  } else if (kind === 'rpm') {
    exec('rpm', ['-Uvh', '--oldpackage', '--replacepkgs', file]);
  } else {
    throw new Error(`unsupported package type ${kind}`);
  }
}

function installLinux(file, kind, installDir) {
  const listFile = path.join(stateDir(), 'supported-versions.json');
  const args = [CLI, 'install-package', '--installer', file, '--kind', kind, '--session-dir', installDir];
  if (fs.existsSync(listFile)) args.push('--list-file', listFile);
  if (process.getuid && process.getuid() === 0) {
    const r = spawnSync(process.execPath, args, { stdio: 'inherit' });
    if (r.status !== 0) throw new Error('installation failed');
    return;
  }
  if (!hasCommand('pkexec')) throw new Error(`pkexec is not available; run: sudo ${process.execPath} ${args.join(' ')}`);
  const r = spawnSync('pkexec', [process.execPath, ...args], { stdio: 'inherit' });
  if (r.status === 126 || r.status === 127) throw new Error('administrator authorization was cancelled');
  if (r.status !== 0) throw new Error('installation failed');
}

function installPackage(opts, { run } = {}) {
  installLinuxAsRoot(opts.installer, opts.kind, run);
  const { patch } = require('./patcher');
  let list = null;
  try { list = JSON.parse(fs.readFileSync(opts.listFile, 'utf8')); } catch { }
  if (!list) list = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'supported-versions.json'), 'utf8'));
  patch(findInstall(opts.sessionDir), { list, log: () => {} });
  return 0;
}

function backupDatabase(userData, fromVersion) {
  const dest = path.join(userData, `detour-backup-${fromVersion}-${new Date().toISOString().replace(/[:.]/g, '-')}`);
  fs.mkdirSync(dest, { recursive: true });
  if (fs.existsSync(path.join(userData, 'sql'))) fs.cpSync(path.join(userData, 'sql'), path.join(dest, 'sql'), { recursive: true });
  for (const f of fs.readdirSync(userData)) {
    const p = path.join(userData, f);
    if (f.endsWith('.json') && fs.statSync(p).isFile()) fs.copyFileSync(p, path.join(dest, f));
  }
  return dest;
}

async function updateSession(opts, deps = {}) {
  const { status } = require('./patcher');
  const {
    launch = require('./launch').launch,
    running = isRunning,
    platform = process.platform,
    windows = installWindows,
    mac = installMac,
    linux = installLinux,
    log = require('./launch').makeLogger(true),
  } = deps;
  const install = findInstall(opts.sessionDir);
  const notice = n => { process.env.SESSION_TOR_NOTICE = JSON.stringify(n); };

  if (opts.waitPid) {
    for (let i = 0; i < 120 && pidAlive(Number(opts.waitPid)); i++) await sleep(500);
  }
  for (let i = 0; running(install); i++) {
    if (i >= 60) throw new Error('Session is still running');
    await sleep(500);
  }

  try {
    if (!opts.installer || !fs.existsSync(opts.installer)) throw new Error('installer not found');
    if (opts.backupFrom) log(`database backup: ${backupDatabase(opts.backupFrom, status(install).version)}`);
    log(`installing Session ${opts.sessionVersion} (${opts.kind || platform})`);
    if (platform === 'win32') windows(opts.installer);
    else if (platform === 'darwin') mac(opts.installer, install.dir);
    else if (platform === 'linux') linux(opts.installer, opts.kind, install.dir);
    else throw new Error(`automatic installation is not supported on ${platform}`);
    const installed = status(findInstall(opts.sessionDir)).version;
    if (opts.sessionVersion && installed !== opts.sessionVersion) {
      throw new Error(`installed version is ${installed}, expected ${opts.sessionVersion}`);
    }
    notice({ kind: 'session-updated', to: installed });
  } catch (e) {
    log(`Session installation failed: ${e.message}`);
    notice({ kind: 'session-update-failed', version: opts.sessionVersion, error: e.message });
  } finally {
    if (opts.installer) fs.rmSync(opts.installer, { force: true });
  }
  return launch({ sessionDir: opts.sessionDir, noUpdate: true });
}

module.exports = { updateSession, installPackage, installWindows, installMac, installLinuxAsRoot, backupDatabase, authenticodeStatus };
