'use strict';

const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { checkIsTor } = require('./tor-hook');

const DEFAULT_PORTS = [9050, 9150];

function parseHostPort(s) {
  const i = s.lastIndexOf(':');
  if (i < 0) throw new Error(`expected host:port, got "${s}"`);
  return { host: s.slice(0, i), port: parseInt(s.slice(i + 1), 10) };
}

function portOpen(host, port, timeoutMs = 2000) {
  return new Promise(resolve => {
    const s = net.connect(port, host);
    const done = v => { s.destroy(); resolve(v); };
    s.setTimeout(timeoutMs, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}

async function isTor(proxy, timeoutMs = 30000) {
  return (await checkIsTor(proxy, timeoutMs)) === 'tor';
}

async function findTor({ socks, seconds = 10, log = () => {} } = {}) {
  const proxies = socks ? [parseHostPort(socks)] : DEFAULT_PORTS.map(port => ({ host: '127.0.0.1', port }));
  const deadline = Date.now() + seconds * 1000;
  do {
    for (const p of proxies) {
      if (await portOpen(p.host, p.port) && await isTor(p)) return p;
    }
    if (Date.now() >= deadline) break;
    log('waiting for Tor...');
    await new Promise(r => setTimeout(r, 3000));
  } while (Date.now() < deadline);
  return null;
}

function torBinaryCandidates() {
  const home = os.homedir();
  const list = [];
  if (process.platform === 'win32') {
    list.push(
      path.join(home, 'Desktop', 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
      path.join(home, 'OneDrive', 'Desktop', 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
    );
  } else if (process.platform === 'darwin') {
    list.push('/Applications/Tor Browser.app/Contents/MacOS/Tor/tor', '/opt/homebrew/bin/tor', '/usr/local/bin/tor');
  } else {
    list.push('/usr/bin/tor', '/usr/local/bin/tor',
      path.join(home, '.local', 'share', 'torbrowser', 'tbb', 'x86_64', 'tor-browser', 'Browser', 'TorBrowser', 'Tor', 'tor'));
  }
  try {
    const cmd = process.platform === 'win32' ? 'where' : 'which';
    const found = execFileSync(cmd, ['tor'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).split(/\r?\n/)[0].trim();
    if (found) list.unshift(found);
  } catch { }
  return list;
}

function startTor({ torPath, port = 9050, dataDir }) {
  const bin = torPath || torBinaryCandidates().find(p => fs.existsSync(p));
  if (!bin) throw new Error('no tor binary found; install Tor or pass --tor-path');
  fs.mkdirSync(dataDir, { recursive: true });
  const child = spawn(bin, ['--ignore-missing-torrc', '--SocksPort', `127.0.0.1:${port}`, '--DataDirectory', dataDir], {
    cwd: path.dirname(bin), detached: true, stdio: 'ignore', windowsHide: true,
  });
  child.unref();
  return bin;
}

module.exports = { findTor, isTor, startTor, portOpen, parseHostPort, torBinaryCandidates, DEFAULT_PORTS };
