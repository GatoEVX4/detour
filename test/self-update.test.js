'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-self-'));
process.env.LOCALAPPDATA = home;
process.env.XDG_STATE_HOME = home;
process.env.HOME = home;

const { selfUpdate, preCheckSessionUpdate, EXIT } = require('../src/launch');
const { stateDir } = require('../src/paths');
const pkg = require('../package.json');

const DAY = 24 * 60 * 60 * 1000;
const tor = { host: '127.0.0.1', port: 9050 };
const log = () => {};
const stateFile = () => path.join(stateDir(), 'update-state.json');
const reset = () => fs.rmSync(stateFile(), { force: true });

test.after(() => fs.rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));

function fakeTx() {
  const tx = { committed: false, rolledBack: false };
  tx.commit = () => { tx.committed = true; };
  tx.rollback = () => { tx.rolledBack = true; };
  return tx;
}

test('check failing for less than 7 days: silent', async () => {
  reset();
  let t = 0;
  const check = async () => ({ status: 'error', error: 'HTTP 404' });
  assert.strictEqual(await selfUpdate(tor, log, { check, now: () => t }), null);
  t = 6 * DAY;
  assert.strictEqual(await selfUpdate(tor, log, { check, now: () => t }), null);
});

test('check failing for 7 days: user is warned', async () => {
  reset();
  let t = 0;
  const check = async () => ({ status: 'error', error: 'HTTP 404' });
  await selfUpdate(tor, log, { check, now: () => t });
  t = 7 * DAY;
  assert.deepStrictEqual(await selfUpdate(tor, log, { check, now: () => t }), { kind: 'update-check-failing', days: 7, error: 'HTTP 404' });
});

test('a successful check resets the failure clock', async () => {
  reset();
  let t = 0;
  await selfUpdate(tor, log, { check: async () => ({ status: 'error', error: 'x' }), now: () => t });
  t = 6 * DAY;
  await selfUpdate(tor, log, { check: async () => ({ status: 'current' }), now: () => t });
  t = 10 * DAY;
  assert.strictEqual(await selfUpdate(tor, log, { check: async () => ({ status: 'error', error: 'x' }), now: () => t }), null);
});

test('rejected and failed downloads are reported with their reason', async () => {
  reset();
  assert.deepStrictEqual(
    await selfUpdate(tor, log, { check: async () => ({ status: 'rejected', version: '9.0.0', error: 'invalid signature' }) }),
    { kind: 'update-rejected', version: '9.0.0', error: 'invalid signature' });
  assert.deepStrictEqual(
    await selfUpdate(tor, log, { check: async () => ({ status: 'failed', version: '9.0.0', error: 'download failed (timeout)' }) }),
    { kind: 'update-failed', version: '9.0.0', error: 'download failed (timeout)' });
});

test('new version starts fine: committed, its exit code is returned', async () => {
  reset();
  const tx = fakeTx();
  let notice;
  const code = await selfUpdate(tor, log, {
    check: async () => ({ status: 'available', version: '9.0.0', files: {} }),
    apply: () => tx,
    rerun: n => { notice = n; return EXIT.OK; },
  });
  assert.strictEqual(code, EXIT.OK);
  assert.ok(tx.committed && !tx.rolledBack);
  assert.deepStrictEqual(notice, { kind: 'updated', from: pkg.version, to: '9.0.0' });
});

for (const [label, exit] of [['crash', null], ['error', EXIT.ERROR], ['patch failure', EXIT.PATCH]]) {
  test(`new version fails to start (${label}): rolled back, user warned, not retried`, async () => {
    reset();
    const tx = fakeTx();
    const r = await selfUpdate(tor, log, {
      check: async () => ({ status: 'available', version: '9.0.0', files: {} }),
      apply: () => tx,
      rerun: () => exit,
    });
    assert.ok(tx.rolledBack && !tx.committed);
    assert.strictEqual(r.kind, 'update-failed');
    assert.match(r.error, /failed to start/);
    let applied = false;
    const again = await selfUpdate(tor, log, {
      check: async () => ({ status: 'available', version: '9.0.0', files: {} }),
      apply: () => { applied = true; return fakeTx(); },
      rerun: () => EXIT.OK,
    });
    assert.strictEqual(again, null);
    assert.strictEqual(applied, false);
  });
}

test('applying the files fails: user warned', async () => {
  reset();
  const r = await selfUpdate(tor, log, {
    check: async () => ({ status: 'available', version: '9.0.0', files: {} }),
    apply: () => { throw new Error('EPERM: operation not permitted'); },
  });
  assert.deepStrictEqual(r, { kind: 'update-failed', version: '9.0.0', error: 'EPERM: operation not permitted' });
});

test('updates disabled: nothing recorded, nothing shown', async () => {
  reset();
  assert.strictEqual(await selfUpdate(tor, log, { check: async () => ({ status: 'disabled' }) }), null);
  assert.ok(!fs.existsSync(stateFile()));
});

test('launcher pre-check: newer Session found before the window opens', async () => {
  const yml = 'version: 1.19.3\nfiles:\n  - url: session-desktop-win-x64-1.19.3.exe\n    sha512: h==\n    size: 9\npath: session-desktop-win-x64-1.19.3.exe\nsha512: h==\n';
  const install = { resources: home };
  const fetch = async url => { assert.match(url, /releases\/latest\/download\/latest\.yml$/); return Buffer.from(yml); };
  const r = await preCheckSessionUpdate(tor, install, { supported: ['1.19.3'] }, '1.19.2', { fetch, platform: 'win32' });
  assert.strictEqual(r.version, '1.19.3');
  assert.strictEqual(r.supported, true);
  assert.strictEqual(r.installer.kind, 'nsis');
  assert.strictEqual(await preCheckSessionUpdate(tor, install, { supported: [] }, '1.19.3', { fetch, platform: 'win32' }), null);
  assert.strictEqual(await preCheckSessionUpdate(tor, install, { supported: [] }, '1.19.2', { fetch: async () => { throw new Error('offline'); }, platform: 'win32' }), null);
});