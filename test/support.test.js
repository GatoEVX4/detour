'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-home-'));
process.env.LOCALAPPDATA = home;
process.env.XDG_STATE_HOME = home;
process.env.HOME = home;

const { resolveList, evaluate, valid } = require('../src/supported');
const { stateDir } = require('../src/paths');
const { mainInjection } = require('../src/patcher');
const realHook = require('../src/tor-hook');

test.after(() => fs.rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

test('list falls back to the bundled copy, then prefers the cache', async () => {
  const bundled = await resolveList({ proxy: null });
  assert.strictEqual(bundled.source, 'bundled');
  assert.ok(valid(bundled));

  fs.mkdirSync(stateDir(), { recursive: true });
  fs.writeFileSync(path.join(stateDir(), 'supported-versions.json'), JSON.stringify({ supported: ['9.9.9'], recommended: '9.9.9' }));
  const cached = await resolveList({ proxy: null });
  assert.strictEqual(cached.source, 'cache');
  assert.deepStrictEqual(cached.supported, ['9.9.9']);
});

test('unreachable remote list uses the local copy', async () => {
  const list = await resolveList({ proxy: { host: '127.0.0.1', port: 1 }, url: 'https://example.invalid/list.json' });
  assert.notStrictEqual(list.source, 'github');
});

test('a failed list refresh is reported with its reason and the age of the copy in use', async () => {
  const noTor = await resolveList({ proxy: null });
  assert.strictEqual(noTor.error, 'Tor is not running');
  const down = await resolveList({ proxy: { host: '127.0.0.1', port: 1 }, url: 'https://example.invalid/list.json' });
  assert.strictEqual(down.source, 'cache');
  assert.match(down.error, /SOCKS5 proxy/);
  assert.match(down.savedAt, /^\d{4}-\d{2}-\d{2}T/);
  const verdict = evaluate(down, '9.9.9');
  assert.strictEqual(verdict.listError, down.error);
  assert.strictEqual(verdict.listSavedAt, down.savedAt);
  const disabled = await resolveList({ proxy: null, url: 'https://github.com/OWNER/x/list.json' });
  assert.strictEqual(disabled.error, undefined);
});

test('list refresh failures are described without the URL', () => {
  const { describeFailure } = require('../src/supported');
  assert.strictEqual(describeFailure(new Error('HTTP 404 for https://raw.githubusercontent.com/a/b/main/list.json')), 'the list was not found on the server (HTTP 404)');
  assert.strictEqual(describeFailure(new Error('HTTP 429 for https://x/y')), 'the server answered HTTP 429');
  assert.strictEqual(describeFailure(new Error('timeout')), 'the connection timed out');
  assert.strictEqual(describeFailure(new Error('invalid format')), 'the server sent an invalid list');
});

test('evaluate', () => {
  const list = { supported: ['1.0.0', '1.1.0'], recommended: '1.1.0', source: 'x' };
  assert.deepStrictEqual(evaluate(list, '1.0.0'), { version: '1.0.0', supported: true, recommended: '1.1.0', source: 'x' });
  assert.strictEqual(evaluate(list, '2.0.0').supported, false);
  assert.strictEqual(evaluate({ supported: ['3.0.0'] }, '1').recommended, '3.0.0');
});

function runMain(stamp, env, extra = {}) {
  const switches = {};
  const ipc = {};
  const calls = [];
  const fakes = {
    fs: { readFileSync: () => JSON.stringify(stamp), existsSync: () => !extra.cliMissing },
    path,
    child_process: {
      spawn: (cmd, args) => {
        calls.push(['spawn', cmd, args]);
        return { unref() {}, once(ev, fn) { if (ev === (extra.spawnFails ? 'error' : 'spawn')) queueMicrotask(() => fn(new Error('spawn ENOENT'))); } };
      },
    },
    electron: {
      app: {
        commandLine: { appendSwitch: (k, v) => { switches[k] = v; } }, on() {}, quit: () => calls.push(['quit']), exit() {},
        whenReady: () => Promise.resolve(), getVersion: () => stamp.sessionVersion, getPath: () => os.tmpdir(),
      },
      ipcMain: { on: (ch, fn) => { ipc[ch] = fn; }, handle: (ch, fn) => { ipc[ch] = fn; } },
      BrowserWindow: { getAllWindows: () => [{ webContents: { send: (ch, d) => calls.push(['send', ch, d]) } }] },
      shell: { openExternal: url => calls.push(['open', url]) },
    },
    '../../tor-hook.js': { install() {}, proxyAddr: () => ({ host: '127.0.0.1', port: 9050 }), ...extra.hook },
  };
  const saved = { ...process.env };
  delete process.env.SESSION_TOR_SUPPORT;
  Object.assign(process.env, env);
  try {
    new Function('require', '__dirname', 'setTimeout', 'setInterval', mainInjection())(m => fakes[m], '/app.asar/ts/mains', extra.setTimeout || (() => {}), () => {});
    return { switches, ipc, calls, locked: process.env.SESSION_TOR_LOCKED, support: JSON.parse(process.env.SESSION_TOR_SUPPORT), tool: JSON.parse(process.env.SESSION_TOR_TOOL) };
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    Object.assign(process.env, saved);
  }
}

const STAMP = {
  sessionVersion: '1.19.1',
  support: { supported: ['1.19.1'], recommended: '1.19.1' },
  uninstall: { node: '/usr/bin/node', cli: '/x/bin/detour.js', sessionDir: '/opt/Session' },
};

test('supported version: normal Tor proxy, not locked', () => {
  const r = runMain(STAMP, {});
  assert.strictEqual(r.locked, '0');
  assert.strictEqual(r.switches['proxy-server'], 'socks5://127.0.0.1:9050');
});

test('unsupported version (from the patch snapshot): locked, Chromium proxy dead', () => {
  const r = runMain({ ...STAMP, sessionVersion: '2.0.0' }, {});
  assert.strictEqual(r.locked, '1');
  assert.strictEqual(r.switches['proxy-server'], 'socks5://127.0.0.1:9');
  assert.strictEqual(r.support.recommended, '1.19.1');
});

test('launcher verdict overrides the snapshot (version removed from the list)', () => {
  const r = runMain(STAMP, { SESSION_TOR_SUPPORT: JSON.stringify({ version: '1.19.1', supported: false, recommended: '1.19.0', source: 'github' }) });
  assert.strictEqual(r.locked, '1');
});

test('Session update: detected, offered, downloaded, handed to the CLI', async () => {
  const info = { newer: true, version: '1.19.2', current: '1.19.1', supported: true, installer: { url: 'https://x/s.exe', name: 's.exe', sha512: 'h' } };
  const r = runMain(STAMP, {}, {
    setTimeout: fn => fn(),
    hook: {
      compareVersions: realHook.compareVersions,
      checkSessionUpdate: async () => info,
      downloadInstaller: async (inst, dir, onProgress) => { onProgress(50, 100); onProgress(-1, -1); return path.join(dir, 's.exe'); },
    },
  });
  await new Promise(res => setImmediate(res));
  assert.deepStrictEqual(await r.ipc['detour:get-session-update'](), info);
  assert.ok(r.calls.some(c => c[0] === 'send' && c[1] === 'detour:session-update'));
  await r.ipc['detour:install-session']();
  const progress = r.calls.filter(c => c[1] === 'detour:install-progress').map(c => c[2].stage);
  assert.deepStrictEqual(progress, ['check', 'download', 'verify', 'closing']);
  const spawn = r.calls.find(c => c[0] === 'spawn');
  assert.deepStrictEqual(spawn[2].slice(0, 8), ['/x/bin/detour.js', 'update-session', '--installer', path.join(os.tmpdir(), 'detour', 's.exe'), '--kind', undefined, '--session-version', '1.19.2']);
  assert.ok(!spawn[2].includes('--backup-from'));
  assert.ok(r.calls.some(c => c[0] === 'quit'));
});

test('Session update: unsupported versions are never installed from the overlay', async () => {
  const r = runMain(STAMP, {}, {
    setTimeout: fn => fn(),
    hook: { checkSessionUpdate: async () => ({ newer: true, version: '1.19.2', supported: false, installer: { url: 'x', name: 's.exe', sha512: 'h' } }) },
  });
  await new Promise(res => setImmediate(res));
  await r.ipc['detour:install-session']();
  assert.ok(!r.calls.some(c => c[0] === 'spawn' || c[0] === 'quit'));
});

test('locked Session does not check for Session updates', async () => {
  let checked = false;
  runMain({ ...STAMP, sessionVersion: '2.0.0' }, {}, { setTimeout: fn => fn(), hook: { checkSessionUpdate: async () => { checked = true; } } });
  await new Promise(res => setImmediate(res));
  assert.strictEqual(checked, false);
});

test('locked: "Install Session X" downgrades when the database allows it, with a backup', async () => {
  const locked = { ...STAMP, sessionVersion: '1.19.2', support: { supported: ['1.19.1'], recommended: '1.19.1' } };
  let downgradeArgs = null;
  const r = runMain(locked, {}, {
    hook: {
      compareVersions: realHook.compareVersions,
      schemaSteps: () => 58,
      checkDowngrade: async a => { downgradeArgs = a; return { ok: true, installedSchema: 58, targetSchema: 58 }; },
      resolveInstaller: async (v, o) => ({ url: 'https://x/s.deb', name: 's.deb', sha512: 'h', kind: 'deb', v, o }),
      downloadInstaller: async (inst, dir) => path.join(dir, inst.name),
    },
  });
  assert.strictEqual(r.locked, '1');
  await r.ipc['detour:install-session'](null, 'compatible');
  assert.deepStrictEqual(downgradeArgs, { installedSchema: 58, target: '1.19.1' });
  const spawn = r.calls.find(c => c[0] === 'spawn');
  assert.ok(spawn, 'installer handed to the CLI');
  const args = spawn[2];
  assert.strictEqual(args[args.indexOf('--session-version') + 1], '1.19.1');
  assert.strictEqual(args[args.indexOf('--kind') + 1], 'deb');
  assert.strictEqual(args[args.indexOf('--backup-from') + 1], os.tmpdir());
  assert.ok(r.calls.some(c => c[0] === 'quit'));
});

test('locked: downgrade refused when the database is newer than the target understands', async () => {
  const locked = { ...STAMP, sessionVersion: '1.19.2', support: { supported: ['1.19.1'], recommended: '1.19.1' } };
  let downloaded = false;
  const r = runMain(locked, {}, {
    hook: {
      compareVersions: realHook.compareVersions,
      schemaSteps: () => 59,
      checkDowngrade: async () => ({ ok: false, reason: 'your messages database was already upgraded past what Session 1.19.1 understands' }),
      resolveInstaller: async () => ({ url: 'x', name: 's.exe', sha512: 'h', kind: 'nsis' }),
      downloadInstaller: async () => { downloaded = true; return 'x'; },
    },
  });
  await r.ipc['detour:install-session'](null, 'compatible');
  const err = r.calls.find(c => c[1] === 'detour:install-progress' && c[2].stage === 'error');
  assert.match(err[2].error, /cannot be installed safely: your messages database was already upgraded/);
  assert.strictEqual(downloaded, false);
  assert.ok(!r.calls.some(c => c[0] === 'spawn' || c[0] === 'quit'));
});

test('"compatible" install is ignored when the running version is supported', async () => {
  let resolved = false;
  const r = runMain(STAMP, {}, { hook: { compareVersions: realHook.compareVersions, resolveInstaller: async () => { resolved = true; } } });
  await r.ipc['detour:install-session'](null, 'compatible');
  assert.strictEqual(resolved, false);
});

test('Session update found by the launcher is used right away, no second check', async () => {
  const pre = { newer: true, version: '1.19.2', current: '1.19.1', supported: false, installer: null };
  let checks = 0;
  const r = runMain(STAMP, { SESSION_TOR_SESSION_UPDATE: JSON.stringify(pre) }, { setTimeout: fn => fn(), hook: { checkSessionUpdate: async () => { checks++; return null; } } });
  await new Promise(res => setImmediate(res));
  assert.deepStrictEqual(await r.ipc['detour:get-session-update'](), pre);
  assert.strictEqual(checks, 0);
  const stale = runMain(STAMP, { SESSION_TOR_SESSION_UPDATE: JSON.stringify({ ...pre, current: '1.0.0' }) }, { setTimeout: fn => fn(), hook: { checkSessionUpdate: async () => { checks++; return null; } } });
  await new Promise(res => setImmediate(res));
  assert.strictEqual(await stale.ipc['detour:get-session-update'](), null);
  assert.strictEqual(checks, 1);
});

test('badge info and project link', () => {
  const r = runMain({ ...STAMP, tool: '1.0.0', urls: { project: 'https://github.com/GatoEVX4/detour' } }, {});
  assert.deepStrictEqual(r.tool, { version: '1.0.0', project: 'https://github.com/GatoEVX4/detour', updaterOff: false });
  const off = runMain({ ...STAMP, tweaks: ['session-updater-off'] }, {});
  assert.strictEqual(off.tool.updaterOff, true);
  r.ipc['detour:action'](null, 'open-project');
  assert.deepStrictEqual(r.calls.find(c => c[0] === 'open'), ['open', 'https://github.com/GatoEVX4/detour']);
  const evil = runMain({ ...STAMP, urls: { project: 'https://evil.example/x' } }, {});
  evil.ipc['detour:action'](null, 'open-project');
  assert.ok(!evil.calls.some(c => c[0] === 'open'));
});

test('notice buttons', async () => {
  const r = runMain({ ...STAMP, sessionVersion: '2.0.0' }, {});
  r.ipc['detour:action'](null, 'download');
  r.ipc['detour:action'](null, 'uninstall');
  await new Promise(res => setImmediate(res));
  r.ipc['detour:action'](null, 'quit');
  assert.deepStrictEqual(r.calls[0], ['open', 'https://github.com/session-foundation/session-desktop/releases/tag/v1.19.1']);
  assert.strictEqual(r.calls[1][0], 'spawn');
  assert.deepStrictEqual(r.calls[1][2].slice(0, 2), ['/x/bin/detour.js', 'uninstall']);
  assert.ok(r.calls[1][2].includes('--wait-pid'));
  assert.deepStrictEqual(r.calls.filter(c => c[0] === 'quit').length, 2);
});

for (const [name, extra, re] of [
  ['the CLI was moved or removed', { cliMissing: true }, /moved or removed/],
  ['node cannot be started', { spawnFails: true }, /ENOENT/],
]) {
  test(`uninstall button: Session stays open and reports it when ${name}`, async () => {
    const r = runMain({ ...STAMP, sessionVersion: '2.0.0' }, {}, extra);
    const sent = [];
    r.ipc['detour:action']({ sender: { send: (ch, d) => sent.push([ch, d]) } }, 'uninstall');
    await new Promise(res => setImmediate(res));
    assert.ok(!r.calls.some(c => c[0] === 'quit'));
    assert.strictEqual(sent[0][0], 'detour:action-failed');
    assert.match(sent[0][1].error, re);
  });
}
