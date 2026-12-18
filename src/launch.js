'use strict';

const fs = require('fs');
const path = require('path');
const { spawn, spawnSync, execFile } = require('child_process');
const { findInstall, isRunning, permissionHint } = require('./session');
const { status, patch } = require('./patcher');
const { findTor, startTor, portOpen } = require('./tor');
const { resolveList, evaluate } = require('./supported');
const { stateDir, CLI } = require('./paths');
const { checkForUpdate, applyFiles } = require('./update');
const { httpsGet } = require('./http');
const { sessionUpdateFromYml, LATEST_YML, RELEASES } = require('./tor-hook');
const pkg = require('../package.json');

const EXIT = { OK: 0, RUNNING: 1, PATCH: 2, TOR: 3, ERROR: 4 };

function makeLogger(toFile) {
  const file = path.join(stateDir(), 'launcher.log');
  if (toFile) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    try { if (fs.statSync(file).size > 512 * 1024) fs.rmSync(file); } catch { }
  }
  const log = msg => {
    const line = `${new Date().toISOString()} ${msg}`;
    console.log(line);
    if (toFile) fs.appendFileSync(file, line + '\n');
  };
  log.file = file;
  return log;
}

function notify(title, body) {
  if (process.platform === 'linux') execFile('notify-send', ['-u', 'critical', title, body], () => {});
  if (process.platform === 'darwin') {
    execFile('osascript', ['-e', `display notification ${JSON.stringify(body)} with title ${JSON.stringify(title)}`], () => {});
  }
}

async function ensureTor(opts, log) {
  let tor = await findTor({ socks: opts.socks, seconds: opts.boot ? 90 : 10, log });
  if (tor || opts.socks) return tor;
  if (await portOpen('127.0.0.1', 9050)) {
    log('port 9050 is open but not a working Tor yet; waiting longer');
    return findTor({ seconds: 120, log });
  }
  const bin = startTor({ torPath: opts.torPath, port: 9050, dataDir: path.join(stateDir(), 'tor-data') });
  log(`started ${bin}`);
  return findTor({ seconds: 180, log });
}

const DAY = 24 * 60 * 60 * 1000;
const CHECK_FAILING_DAYS = 7;
const updateStateFile = () => path.join(stateDir(), 'update-state.json');

function readUpdateState() {
  try { return JSON.parse(fs.readFileSync(updateStateFile(), 'utf8')); } catch { return {}; }
}

function writeUpdateState(st) {
  fs.mkdirSync(stateDir(), { recursive: true });
  fs.writeFileSync(updateStateFile(), JSON.stringify(st, null, 2));
}

async function selfUpdate(tor, log, { check = checkForUpdate, apply = applyFiles, rerun = rerunUpdated, now = Date.now } = {}) {
  const st = readUpdateState();
  const u = await check({ proxy: tor, log });
  if (u.status === 'disabled') return null;
  if (u.status === 'error') {
    st.firstFailure = st.firstFailure ?? now();
    writeUpdateState(st);
    const days = Math.floor((now() - Math.max(st.lastSuccess ?? 0, st.firstFailure)) / DAY);
    return days >= CHECK_FAILING_DAYS ? { kind: 'update-check-failing', days, error: u.error } : null;
  }
  st.lastSuccess = now();
  st.firstFailure = null;
  writeUpdateState(st);
  if (u.status === 'rejected') return { kind: 'update-rejected', version: u.version, error: u.error };
  if (u.status === 'failed') return { kind: 'update-failed', version: u.version, error: u.error };
  if (u.status !== 'available') return null;
  if (st.failedVersion === u.version) {
    log(`skipping Detour ${u.version}: it failed to start before`);
    return null;
  }

  log(`updating Detour ${pkg.version} -> ${u.version}`);
  let tx;
  try {
    tx = apply(u.files);
  } catch (e) {
    log(`update failed, keeping ${pkg.version}: ${e.message}`);
    return { kind: 'update-failed', version: u.version, error: e.message };
  }
  const code = rerun({ kind: 'updated', from: pkg.version, to: u.version });
  if (code === null || code === EXIT.PATCH || code === EXIT.ERROR) {
    tx.rollback();
    writeUpdateState({ ...readUpdateState(), failedVersion: u.version });
    log(`Detour ${u.version} failed to start (exit ${code}); rolled back to ${pkg.version}`);
    return { kind: 'update-failed', version: u.version, error: `version ${u.version} failed to start, so ${pkg.version} was restored` };
  }
  tx.commit();
  return code;
}

function rerunUpdated(notice) {
  const r = spawnSync(process.execPath, [CLI, ...process.argv.slice(2)], {
    stdio: 'inherit',
    env: { ...process.env, SESSION_TOR_UPDATED: '1', SESSION_TOR_NOTICE: JSON.stringify(notice) },
  });
  return r.error ? null : r.status;
}

async function preCheckSessionUpdate(tor, install, list, current, { fetch = httpsGet, platform = process.platform } = {}) {
  const yml = LATEST_YML[platform];
  if (!yml) return null;
  let packageType = null;
  try { packageType = fs.readFileSync(path.join(install.resources, 'package-type'), 'utf8').trim(); } catch { }
  try {
    const text = (await fetch(`${RELEASES}/latest/download/${yml}`, tor, { maxBytes: 256 * 1024 })).toString('utf8');
    const info = sessionUpdateFromYml(text, { current, list, platform, packageType });
    return info.newer ? info : null;
  } catch {
    return null;
  }
}

async function launch(opts = {}) {
  const log = makeLogger(true);
  log(`---- launch (boot=${!!opts.boot})`);
  const fail = (code, msg) => {
    log(msg);
    if (opts.boot) notify('Session via Tor', `${msg} Session was NOT started, so nothing went out without Tor. Details: ${log.file}`);
    return code;
  };

  let install;
  try {
    install = findInstall(opts.sessionDir);
  } catch (e) {
    return fail(EXIT.ERROR, e.message);
  }
  if (isRunning(install)) {
    log('Session is already running; nothing to do.');
    return EXIT.RUNNING;
  }

  let tor;
  try {
    tor = await ensureTor(opts, log);
  } catch (e) {
    return fail(EXIT.TOR, `Tor could not be started: ${e.message}.`);
  }
  if (!tor) return fail(EXIT.TOR, 'Tor did not become ready in time. Start Tor (or Tor Browser) and try again.');
  log(`Tor OK on ${tor.host}:${tor.port}`);

  let notice = null;
  if (!opts.noUpdate && !process.env.SESSION_TOR_UPDATED) notice = await selfUpdate(tor, log);
  if (typeof notice === 'number') return notice;

  const list = await resolveList({ proxy: tor, log });

  let st;
  try {
    st = status(install);
    if (!st.patched || st.outdated) {
      log(st.patched ? 'patch is from an older Detour version: re-patching' : `Session ${st.version} is not patched (new install/update): patching`);
      patch(install, { log, list });
      st = status(install);
    }
  } catch (e) {
    const hint = e.code === 'EACCES' || e.code === 'EPERM' ? `. No write permission: ${permissionHint('"detour install"')}` : '';
    return fail(EXIT.PATCH, `The Tor patch could not be applied: ${e.message}${hint}`);
  }

  const support = evaluate(list, st.version);
  log(`Session ${st.version}: ${support.supported ? 'supported' : 'NOT VERIFIED, starting locked (offline)'} (list: ${list.source})`);
  const sessionUpdate = support.supported ? await preCheckSessionUpdate(tor, install, list, st.version) : null;
  if (sessionUpdate) log(`Session ${sessionUpdate.version} is available (${sessionUpdate.supported ? 'supported' : 'not verified yet'})`);

  const child = spawn(install.exe, [], {
    cwd: path.dirname(install.exe),
    env: {
      ...process.env,
      ...(notice ? { SESSION_TOR_NOTICE: JSON.stringify(notice) } : {}),
      ...(sessionUpdate ? { SESSION_TOR_SESSION_UPDATE: JSON.stringify(sessionUpdate) } : {}),
      SESSION_TOR_SOCKS: `${tor.host}:${tor.port}`, SESSION_TOR_SUPPORT: JSON.stringify(support) },
    detached: true,
    stdio: 'ignore',
  });
  child.unref();
  return EXIT.OK;
}

module.exports = { launch, makeLogger, ensureTor, selfUpdate, preCheckSessionUpdate, EXIT };
