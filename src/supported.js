'use strict';

const fs = require('fs');
const path = require('path');
const { httpsGet } = require('./http');
const { stateDir } = require('./paths');
const pkg = require('../package.json');

const BUNDLED = path.join(__dirname, '..', 'supported-versions.json');
const cacheFile = () => path.join(stateDir(), 'supported-versions.json');

function valid(list) {
  return !!list && Array.isArray(list.supported) && list.supported.every(v => typeof v === 'string') &&
    (list.recommended === undefined || typeof list.recommended === 'string');
}

function describeFailure(e) {
  const msg = String((e && e.message) || e);
  if (/^HTTP 404/.test(msg)) return 'the list was not found on the server (HTTP 404)';
  if (/^HTTP \d+/.test(msg)) return `the server answered ${msg.match(/^HTTP \d+/)[0]}`;
  if (/timeout|timed out/i.test(msg)) return 'the connection timed out';
  if (/JSON|invalid format/i.test(msg)) return 'the server sent an invalid list';
  return msg.replace(/\s+for https?:\/\/\S+/, '');
}

async function resolveList({ proxy, url = process.env.SESSION_TOR_SUPPORTED_URL || pkg.supportedVersionsUrl, log = () => {} } = {}) {
  let error = null;
  if (url && !url.includes('/OWNER/')) {
    if (!proxy) error = 'Tor is not running';
    else {
      try {
        const list = JSON.parse((await httpsGet(url, proxy, { maxBytes: 256 * 1024 })).toString('utf8'));
        if (!valid(list)) throw new Error('invalid format');
        fs.mkdirSync(stateDir(), { recursive: true });
        fs.writeFileSync(cacheFile(), JSON.stringify(list, null, 2));
        return { ...list, source: 'github' };
      } catch (e) {
        error = describeFailure(e);
        log(`The list of verified versions could not be updated: ${error}. Using a local copy.`);
      }
    }
  }
  const failure = error ? { error } : {};
  try {
    const list = JSON.parse(fs.readFileSync(cacheFile(), 'utf8'));
    if (valid(list)) return { ...list, source: 'cache', savedAt: fs.statSync(cacheFile()).mtime.toISOString(), ...failure };
  } catch { }
  return { ...JSON.parse(fs.readFileSync(BUNDLED, 'utf8')), source: 'bundled', ...failure };
}

function evaluate(list, version) {
  return {
    version,
    supported: list.supported.includes(version),
    recommended: list.recommended || list.supported[list.supported.length - 1] || null,
    source: list.source,
    ...(list.error ? { listError: list.error, listSavedAt: list.savedAt || null } : {}),
  };
}

module.exports = { resolveList, evaluate, valid, describeFailure };
