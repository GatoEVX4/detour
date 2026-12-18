'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const asar = () => import('@electron/asar');
const { Archive } = require('../src/asar');
const patcher = require('../src/patcher');

const BASE = {
  'package.json': JSON.stringify({ version: '1.19.1', dependencies: { 'node-fetch': '2' } }),
  'preload.js': 'window.x = 1;\n',
  'ts/mains/main_node.js': '"use strict";\nrequire("electron");\n',
  'ts/session/utils/InsecureNodeFetch.js': 'const f = require("node-fetch");\n',
  'ts/session/apis/seed_node_api/SeedNodeAPI.js': 'const tls_1 = require("tls");\ntls_1.default.checkServerIdentity(h, c);\n',
};

async function fakeInstall(extra = {}, mutate = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-inst-'));
  const src = path.join(dir, 'src');
  for (const [p, c] of Object.entries({ ...BASE, ...mutate, ...extra })) {
    fs.mkdirSync(path.dirname(path.join(src, p)), { recursive: true });
    fs.writeFileSync(path.join(src, p), c);
  }
  const resources = path.join(dir, 'resources');
  fs.mkdirSync(resources);
  const file = path.join(resources, 'app.asar');
  await (await asar()).createPackageWithOptions(src, file, {});
  return { dir, resources, asar: file, backup: file + '.orig', exe: path.join(dir, 'none'), fuseBinary: null };
}

const cleanup = inst => fs.rmSync(inst.dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });

test('check accepts the known layout', async () => {
  const inst = await fakeInstall();
  try {
    const r = patcher.check(inst.asar);
    assert.deepStrictEqual(r.problems, []);
    assert.ok(r.ok);
  } finally { cleanup(inst); }
});

const bad = [
  ['direct socket', { 'ts/session/x.js': 'const net_1 = require("net");\nnet_1.default.connect(1, "h");\n' }, {}, /direct socket API/],
  ['udp', { 'ts/session/y.js': 'const d = require("dgram");\n' }, {}, /raw network module/],
  ['websocket client', { 'ts/session/w.js': 'const ws_1 = require("ws");\n' }, {}, /raw network module/],
  ['worker thread', { 'ts/node/w.js': 'const { Worker } = require("node:worker_threads");\n' }, {}, /worker thread/],
  ['websocket dependency', {}, { 'package.json': JSON.stringify({ version: '1.19.1', dependencies: { ws: '8' } }) }, /new network dependency: ws/],
  ['main-process global fetch', { 'ts/node/z.js': 'await fetch("https://example.com");\n' }, {}, /global fetch/],
  ['unknown native module', { 'node_modules/evil/evil.node': 'MZ' }, {}, /unknown native module/],
  ['moved injection point', {}, { 'ts/mains/main_node.js': 'require("electron");\n' }, /use strict/],
  ['network layer changed', {}, { 'ts/session/utils/InsecureNodeFetch.js': 'module.exports = globalThis.fetch;\n' }, /no longer uses node-fetch/],
];
for (const [name, extra, mutate, re] of bad) {
  test(`check rejects: ${name}`, async () => {
    const inst = await fakeInstall(extra, mutate);
    try {
      const r = patcher.check(inst.asar);
      assert.ok(!r.ok);
      assert.match(r.problems.join('\n'), re);
    } finally { cleanup(inst); }
  });
}

test('patch, re-patch and restore', async () => {
  const inst = await fakeInstall();
  const log = () => {};
  try {
    const original = fs.readFileSync(inst.asar);
    patcher.patch(inst, { log });
    let a = new Archive(inst.asar);
    assert.ok(patcher.isPatched(a));
    assert.match(a.read('preload.js').toString(), /^require\('\.\/tor-hook\.js'\)\.install\('renderer', \{ ui: true \}\)/);
    assert.match(a.read('ts/mains/main_node.js').toString(), /^"use strict";\n\n\(function sessionTor\(\) \{\n[\s\S]*require\('\.\.\/\.\.\/tor-hook\.js'\)/);
    assert.ok(a.read('tor-hook.js').length > 1000);
    assert.deepStrictEqual(fs.readFileSync(inst.backup), original);
    assert.strictEqual(patcher.status(inst).backup, 'clean');
    assert.strictEqual(patcher.status(inst).outdated, false);
    assert.match(patcher.status(inst).stamp.build, /^[0-9a-f]{16}$/);

    patcher.patch(inst, { log });
    a = new Archive(inst.asar);
    assert.strictEqual((a.read('preload.js').toString().match(/tor-hook/g) || []).length, 1);

    patcher.restore(inst, { log });
    assert.deepStrictEqual(fs.readFileSync(inst.asar), original);
    assert.ok(!fs.existsSync(inst.backup));
  } finally { cleanup(inst); }
});

const DIALOG = 'ts/components/dialog/OnionStatusPathDialog.js';
const DIALOG_SRC = `function useOnionPathWithUsAndNetwork() {
  const onionPath = (0, onions_1.useFirstOnionPath)();
  if (onionPath.length === 0) {
    return [];
  }
  return [{
    label: (0, localeTools_1.tr)('you')
  }, ...onionPath.map((node, index) => {
    return { ...node };
  }), {
    label: (0, localeTools_1.tr)('onionRoutingPathDestination')
  }];
}
function lights(onionPath, glowingIndex) {
  const t1 = (_, index) => jsx_runtime_1.jsx(OnionNodeStatusLight, {
        glowing: index === glowingIndex
      }, \`light-\${index}\`);
  return onionPath.map(t1);
}
const OnionNodeStatusLight = props => {
  const {
    glowing,
    dataTestId
  } = props;
  return (0, jsx_runtime_1.jsx)(ModalStatusLight, {
    glowing: glowing,
    color: 'var(--button-path-default-color)',
    dataTestId: dataTestId
  });
};
function showsSpinner(isOnline, nodes, reader) {
  if (!isOnline || !nodes || nodes.length <= 0 || !reader) {
    return true;
  }
  return false;
}
`;

test('UI tweak: the onion path dialog shows a Tor hop whose colour follows the Tor state', async () => {
  const { pathDotColor } = require('../src/tor-hook');
  const inst = await fakeInstall({ [DIALOG]: DIALOG_SRC });
  const GREEN = 'var(--button-path-default-color)';
  try {
    const logs = [];
    patcher.patch(inst, { log: m => logs.push(m) });
    assert.ok(!logs.some(l => /code changed/.test(l)), logs.join('\n'));
    const a = new Archive(inst.asar);
    assert.deepStrictEqual(JSON.parse(a.read(patcher.STAMP)).tweaks, ['tor-hop', 'tor-hop-offline']);
    const out = a.read(DIALOG).toString();
    const load = (state, onionPath = [{ ip: '1.1.1.1' }, { ip: '2.2.2.2' }]) => {
      globalThis.__detourTorHop = state !== null;
      globalThis.__detourTorDown = () => state === 'offline';
      globalThis.__detourDotColor = state === null ? undefined : role => pathDotColor(role, state);
      const jsx = (comp, props) => (typeof comp === 'function' ? comp(props) : props);
      const r = new Function('onions_1', 'localeTools_1', 'jsx_runtime_1', 'ModalStatusLight',
        `${out}; return { path: useOnionPathWithUsAndNetwork(), lights, showsSpinner };`)(
        { useFirstOnionPath: () => onionPath }, { tr: k => k }, { jsx }, 'ModalStatusLight');
      return { labels: r.path.map(n => n.label || n.ip), colors: r.lights(r.path, 0).map(l => l.color), spinner: online => r.showsSpinner(online, r.path, {}) };
    };

    const tor = load('tor');
    assert.deepStrictEqual(tor.labels, ['you', 'Tor', '1.1.1.1', '2.2.2.2', 'onionRoutingPathDestination']);
    assert.deepStrictEqual(tor.colors, [GREEN, '#a259ff', GREEN, GREEN, GREEN]);
    assert.strictEqual(tor.spinner(true), false);
    assert.strictEqual(tor.spinner(false), true);

    const down = load('offline');
    assert.deepStrictEqual(down.labels, tor.labels);
    assert.deepStrictEqual(down.colors, [GREEN, '#e6a23c', '#8a8a8a', '#8a8a8a', '#8a8a8a']);
    assert.strictEqual(down.spinner(false), false);

    const downNoPath = load('offline', []);
    assert.deepStrictEqual(downNoPath.labels, ['you', 'Tor', 'onionRoutingPathDestination']);
    assert.deepStrictEqual(downNoPath.colors, [GREEN, '#e6a23c', '#8a8a8a']);
    assert.strictEqual(downNoPath.spinner(false), false);

    assert.deepStrictEqual(load('not-tor').colors, [GREEN, '#ff4d4d', GREEN, GREEN, GREEN]);
    assert.deepStrictEqual(load('tor', []).labels, []);

    const unhooked = load(null);
    assert.deepStrictEqual(unhooked.labels, ['you', '1.1.1.1', '2.2.2.2', 'onionRoutingPathDestination']);
    assert.ok(unhooked.colors.every(c => c === GREEN));
  } finally {
    delete globalThis.__detourTorHop; delete globalThis.__detourTorDown; delete globalThis.__detourDotColor;
    cleanup(inst);
  }
});

test('Tor tracker: reacts at once when the proxy dies, rechecks when it is back, backs off while it is down', async () => {
  const { trackTor } = require('../src/tor-hook');
  const seen = [];
  const delays = [];
  let result = 'tor';
  let checks = 0;
  let watcher;
  let tick;
  const tracker = trackTor({
    onChange: s => seen.push(s),
    check: async () => { checks++; return result; },
    probe: async () => result !== 'error',
    watch: fn => { watcher = fn; },
    timers: { setTimeout: (fn, ms) => { delays.push(ms); return fn; }, clearTimeout() {}, setInterval: fn => { tick = fn; } },
    okMs: 600, errMs: 60,
  });
  const settle = () => new Promise(r => setImmediate(r));
  tracker.start();
  await settle();
  assert.deepStrictEqual(seen, ['tor']);
  assert.strictEqual(delays.at(-1), 600);

  watcher({ ok: false, proxyDown: false });
  assert.strictEqual(tracker.state(), 'tor');
  watcher({ ok: false, proxyDown: true });
  assert.strictEqual(tracker.state(), 'offline');
  assert.strictEqual(checks, 1);

  result = 'error';
  const before = checks;
  watcher({ ok: true, proxyDown: false });
  await settle();
  assert.strictEqual(checks, before + 1);
  assert.strictEqual(delays.at(-1), 60);

  result = 'tor';
  await tick();
  await settle();
  assert.strictEqual(tracker.state(), 'tor');
  assert.deepStrictEqual(seen, ['tor', 'offline', 'tor']);

  result = 'error';
  await tick();
  assert.strictEqual(tracker.state(), 'offline');
});

test('UI tweak is skipped (not fatal) when the dialog code changed', async () => {
  const inst = await fakeInstall({ [DIALOG]: 'function somethingElse() {}\n' });
  const logs = [];
  try {
    patcher.patch(inst, { log: m => logs.push(m) });
    assert.ok(patcher.isPatched(new Archive(inst.asar)));
    assert.match(logs.join('\n'), /UI tweak .* skipped/);
  } finally { cleanup(inst); }
});

test("Session's own update checks are switched off and recorded in the stamp", async () => {
  const inst = await fakeInstall({
    'ts/updater/updater.js': 'async function checkForUpdates(getMainWindow, logger, force, triggeredByNewRelease) {\n  return doCheck();\n}\n',
  });
  try {
    patcher.patch(inst, { log: () => {} });
    const a = new Archive(inst.asar);
    const out = a.read('ts/updater/updater.js').toString();
    assert.match(out, /triggeredByNewRelease\) \{\n  return false;\n  return doCheck\(\);/);
    assert.deepStrictEqual(JSON.parse(a.read(patcher.STAMP).toString()).tweaks, ['session-updater-off']);
  } finally { cleanup(inst); }
});

test('patch refuses an incompatible build and leaves it untouched', async () => {
  const inst = await fakeInstall({ 'ts/session/x.js': 'net.connect(1)\n' });
  try {
    const original = fs.readFileSync(inst.asar);
    assert.throws(() => patcher.patch(inst, { log: () => {} }), /compatibility check/);
    assert.deepStrictEqual(fs.readFileSync(inst.asar), original);
  } finally { cleanup(inst); }
});
