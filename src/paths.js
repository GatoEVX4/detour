'use strict';

const os = require('os');
const path = require('path');

function stateDir() {
  const home = os.homedir();
  if (process.platform === 'win32') return path.join(process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'detour');
  if (process.platform === 'darwin') return path.join(home, 'Library', 'Application Support', 'detour');
  return path.join(process.env.XDG_STATE_HOME || path.join(home, '.local', 'state'), 'detour');
}

const CLI = path.resolve(__dirname, '..', 'bin', 'detour.js');

module.exports = { stateDir, CLI };
