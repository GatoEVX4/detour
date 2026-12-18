'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { stateDir, CLI } = require('./paths');

function launchArgs(opts) {
  const a = ['launch', '--boot'];
  if (opts.sessionDir) a.push('--session-dir', path.resolve(opts.sessionDir));
  if (opts.socks) a.push('--socks', opts.socks);
  if (opts.torPath) a.push('--tor-path', path.resolve(opts.torPath));
  if (opts.noUpdate) a.push('--no-update');
  return a;
}

function targetFile() {
  const home = os.homedir();
  if (process.platform === 'win32') {
    return path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'),
      'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup', 'detour.vbs');
  }
  if (process.platform === 'darwin') return path.join(home, 'Library', 'LaunchAgents', 'org.detour.launch.plist');
  return path.join(process.env.XDG_CONFIG_HOME || path.join(home, '.config'), 'autostart', 'detour.desktop');
}

function windowsVbs(args) {
  const q = s => `"${s}"`;
  const cmd = [q(process.execPath), q(CLI), ...args.map(a => (/\s/.test(a) ? q(a) : a))].join(' ');
  const vbsString = s => `"${s.replace(/"/g, '""')}"`;
  const logFile = path.join(stateDir(), 'launcher.log');
  return [
    'Option Explicit',
    'Dim sh, rc, msg',
    'Set sh = CreateObject("WScript.Shell")',
    `rc = sh.Run(${vbsString(cmd)}, 0, True)`,
    'Select Case rc',
    '  Case 0, 1: WScript.Quit 0',
    '  Case 2: msg = "Couldn\'t put the Tor patch on Session. That can happen right after a Session update."',
    '  Case 3: msg = "Tor didn\'t come up in time. Start Tor (or Tor Browser), then open Session again."',
    '  Case Else: msg = "Something went wrong (code " & rc & ")."',
    'End Select',
    `MsgBox msg & vbCrLf & "Session was NOT started, so nothing went out without Tor." & vbCrLf & vbCrLf & "The details are in the log: " & ${vbsString(logFile)}, vbExclamation, "Session via Tor"`,
    'WScript.Quit rc',
    '',
  ].join('\r\n');
}

function linuxDesktop(args) {
  const q = s => `"${s.replace(/(["`$\\])/g, '\\$1')}"`;
  return [
    '[Desktop Entry]',
    'Type=Application',
    'Name=Session via Tor',
    `Exec=${[q(process.execPath), q(CLI), ...args.map(q)].join(' ')}`,
    'X-GNOME-Autostart-enabled=true',
    'NoDisplay=true',
    '',
  ].join('\n');
}

function macPlist(args) {
  const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const items = [process.execPath, CLI, ...args].map(a => `    <string>${esc(a)}</string>`).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>org.detour.launch</string>
  <key>ProgramArguments</key>
  <array>
${items}
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
`;
}

function install(opts = {}) {
  const args = launchArgs(opts);
  const file = targetFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const content = process.platform === 'win32' ? windowsVbs(args) : process.platform === 'darwin' ? macPlist(args) : linuxDesktop(args);
  fs.writeFileSync(file, content);
  return file;
}

function uninstall() {
  const file = targetFile();
  if (!fs.existsSync(file)) return null;
  fs.rmSync(file);
  return file;
}

module.exports = { install, uninstall, targetFile };
