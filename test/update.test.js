'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const zlib = require('zlib');
const https = require('https');
const crypto = require('crypto');
const { checkForUpdate, applyFiles, packageFiles, verifyManifest, compareVersions, signedMessage } = require('../src/update');

const fixtures = path.join(__dirname, 'fixtures');
const cert = fs.readFileSync(path.join(fixtures, 'localhost.crt'));
const key = fs.readFileSync(path.join(fixtures, 'localhost.key'));

function e2eTgz(entries) {
  const blocks = [];
  for (const [name, content] of Object.entries(entries)) {
    const data = Buffer.from(content);
    const h = Buffer.alloc(512);
    h.write(name, 0, 100);
    h.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write('0', 156);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(blocks));
}

const e2eListen = s => new Promise(r => s.listen(0, '127.0.0.1', () => r(s.address().port)));

async function runE2E() {
  const socks = net.createServer(c => {
    c.on('error', () => {});
    c.once('data', () => {
      c.write(Buffer.from([5, 0]));
      c.once('data', r => {
        const host = r.subarray(5, 5 + r[4]).toString();
        const port = r.readUInt16BE(5 + r[4]);
        const up = net.connect(port, host === 'localhost' ? '127.0.0.1' : host, () => {
          c.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
          c.pipe(up);
          up.pipe(c);
        });
        up.on('error', () => c.destroy());
      });
    });
  });
  const socksPort = await e2eListen(socks);

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const pkgTgz = e2eTgz({
    'package/package.json': JSON.stringify({ version: '9.0.0' }),
    'package/bin/detour.js': 'new cli',
    'package/src/new.js': 'new module',
  });
  const sha256 = crypto.createHash('sha256').update(pkgTgz).digest('hex');
  let manifest;
  const server = https.createServer({ cert, key }, (req, res) => {
    if (req.url === '/update.json') return res.end(JSON.stringify(manifest));
    if (req.url === '/release.tgz') { res.writeHead(302, { Location: '/assets/release.tgz' }); return res.end(); }
    if (req.url === '/assets/release.tgz') return res.end(pkgTgz);
    res.writeHead(404); res.end();
  });
  const port = await e2eListen(server);
  const base = `https://localhost:${port}`;
  const proxy = { host: '127.0.0.1', port: socksPort };
  manifest = {
    version: '9.0.0',
    url: `${base}/release.tgz`,
    sha256,
    signature: crypto.sign(null, signedMessage('9.0.0', sha256), privateKey).toString('base64'),
  };

  const results = {};
  const ok = await checkForUpdate({ proxy, url: `${base}/update.json`, current: '1.0.0', publicKey: publicB64 });
  results.available = ok.status;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-e2e-'));
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'src', 'old.js'), 'old');
  applyFiles(ok.files, root).commit();
  results.applied = fs.readFileSync(path.join(root, 'src', 'new.js'), 'utf8') === 'new module' && !fs.existsSync(path.join(root, 'src', 'old.js'));
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });

  results.current = (await checkForUpdate({ proxy, url: `${base}/update.json`, current: '9.0.0', publicKey: publicB64 })).status;

  const realSig = manifest.signature;
  manifest.signature = crypto.sign(null, signedMessage('9.0.0', sha256), crypto.generateKeyPairSync('ed25519').privateKey).toString('base64');
  results.forged = (await checkForUpdate({ proxy, url: `${base}/update.json`, current: '1.0.0', publicKey: publicB64 })).status;

  manifest.signature = realSig;
  manifest.sha256 = 'f'.repeat(64);
  manifest.signature = crypto.sign(null, signedMessage('9.0.0', manifest.sha256), privateKey).toString('base64');
  results.badHash = (await checkForUpdate({ proxy, url: `${base}/update.json`, current: '1.0.0', publicKey: publicB64 })).status;

  manifest.sha256 = sha256;
  manifest.signature = realSig;
  manifest.url = `${base}/missing.tgz`;
  const dl = await checkForUpdate({ proxy, url: `${base}/update.json`, current: '1.0.0', publicKey: publicB64 });
  results.downloadFailed = `${dl.status}: ${dl.error}`;

  results.unreachable = (await checkForUpdate({ proxy: { host: '127.0.0.1', port: 1 }, url: `${base}/update.json`, current: '1.0.0', publicKey: publicB64 })).status;

  server.close();
  socks.close();
  process.stdout.write(JSON.stringify(results));
}

if (process.env.SESSION_TOR_E2E_CHILD) {
  runE2E().catch(e => { console.error(e); process.exit(1); });
  return;
}

function tgz(entries) {
  const blocks = [];
  for (const [name, content] of Object.entries(entries)) {
    const data = Buffer.from(content);
    const h = Buffer.alloc(512);
    h.write(name, 0, 100, 'utf8');
    h.write('0000644\0', 100);
    h.write('0000000\0', 108);
    h.write('0000000\0', 116);
    h.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write('00000000000\0', 136);
    h.write('        ', 148);
    h.write('0', 156);
    h.write('ustar\0', 257);
    h.write('00', 263);
    const sum = h.reduce((a, b) => a + b, 0);
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(blocks));
}

function keys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, publicB64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') };
}

function manifest(privateKey, version, sha256) {
  return { version, url: 'https://example.com/x.tgz', sha256, signature: crypto.sign(null, signedMessage(version, sha256), privateKey).toString('base64') };
}

test('compareVersions', () => {
  assert.strictEqual(compareVersions('1.0.1', '1.0.0'), 1);
  assert.strictEqual(compareVersions('1.0.0', '1.0.0'), 0);
  assert.strictEqual(compareVersions('1.9.0', '1.10.0'), -1);
  assert.strictEqual(compareVersions('2.0', '1.99.99'), 1);
});

test('signature: valid, tampered, wrong key', () => {
  const k = keys();
  const sha = 'a'.repeat(64);
  const m = manifest(k.privateKey, '1.0.1', sha);
  verifyManifest(m, k.publicB64);
  assert.throws(() => verifyManifest({ ...m, version: '9.9.9' }, k.publicB64), /invalid signature/);
  assert.throws(() => verifyManifest({ ...m, sha256: 'b'.repeat(64) }, k.publicB64), /invalid signature/);
  assert.throws(() => verifyManifest(m, keys().publicB64), /invalid signature/);
  assert.throws(() => verifyManifest({ ...m, sha256: 'nothex' }, k.publicB64), /invalid update manifest/);
});

test('packageFiles extracts an npm pack tarball and rejects path traversal', () => {
  const files = packageFiles(tgz({
    'package/package.json': '{"version":"1.0.1"}',
    'package/bin/detour.js': 'cli',
    'package/src/a.js': 'a',
  }));
  assert.deepStrictEqual(Object.keys(files).sort(), ['bin/detour.js', 'package.json', 'src/a.js']);
  assert.strictEqual(files['src/a.js'].toString(), 'a');
  assert.throws(() => packageFiles(tgz({ 'package/../../evil.js': 'x', 'package/package.json': '{}', 'package/bin/detour.js': '' })), /unsafe path/);
  assert.throws(() => packageFiles(tgz({ 'package/package.json': '{}' })), /incomplete/);
});

test('applyFiles replaces managed files, removes stale ones, keeps the rest', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-upd-'));
  try {
    const w = (rel, s) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), s); };
    w('package.json', 'old');
    w('bin/detour.js', 'old cli');
    w('src/a.js', 'old a');
    w('src/stale.js', 'stale');
    w('node_modules/x/index.js', 'dep');
    w('test/t.js', 'test');
    const tx = applyFiles({ 'package.json': Buffer.from('new'), 'bin/detour.js': Buffer.from('new cli'), 'src/a.js': Buffer.from('new a'), 'src/b.js': Buffer.from('b') }, root);
    tx.commit();
    const r = rel => fs.readFileSync(path.join(root, rel), 'utf8');
    assert.strictEqual(r('package.json'), 'new');
    assert.strictEqual(r('src/a.js'), 'new a');
    assert.strictEqual(r('src/b.js'), 'b');
    assert.ok(!fs.existsSync(path.join(root, 'src/stale.js')));
    assert.strictEqual(r('node_modules/x/index.js'), 'dep');
    assert.strictEqual(r('test/t.js'), 'test');
    assert.deepStrictEqual(fs.readdirSync(root).filter(n => n.startsWith('.update')), []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('applyFiles rolls back when writing fails', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-upd-'));
  try {
    fs.mkdirSync(path.join(root, 'src', 'blocker'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', 'a.js'), 'old a');
    fs.writeFileSync(path.join(root, 'src', 'stale.js'), 'stale');
    assert.throws(() => applyFiles({ 'src/a.js': Buffer.from('new a'), 'src/blocker': Buffer.from('x') }, root));
    assert.strictEqual(fs.readFileSync(path.join(root, 'src', 'a.js'), 'utf8'), 'old a');
    assert.strictEqual(fs.readFileSync(path.join(root, 'src', 'stale.js'), 'utf8'), 'stale');
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('end to end over SOCKS + TLS: download, redirect, verify, apply; forged and tampered updates rejected', () => {
  const { execFileSync } = require('child_process');
  const out = execFileSync(process.execPath, [__filename], {
    env: { ...process.env, SESSION_TOR_E2E_CHILD: '1', NODE_EXTRA_CA_CERTS: path.join(__dirname, 'fixtures', 'localhost.crt') },
    encoding: 'utf8',
    timeout: 60000,
  });
  const results = JSON.parse(out);
  assert.match(results.downloadFailed, /^failed: download failed \(HTTP 404 for https:\/\/localhost:\d+\/missing\.tgz\)$/);
  delete results.downloadFailed;
  assert.deepStrictEqual(results, {
    available: 'available',
    applied: true,
    current: 'current',
    forged: 'rejected',
    badHash: 'rejected',
    unreachable: 'error',
  });
});

test('applyFiles transaction: rollback restores the previous version', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-upd-'));
  try {
    fs.mkdirSync(path.join(root, 'src'));
    fs.writeFileSync(path.join(root, 'src', 'a.js'), 'old a');
    fs.writeFileSync(path.join(root, 'src', 'gone.js'), 'old gone');
    const tx = applyFiles({ 'src/a.js': Buffer.from('new a'), 'src/new.js': Buffer.from('new') }, root);
    assert.strictEqual(fs.readFileSync(path.join(root, 'src', 'a.js'), 'utf8'), 'new a');
    tx.rollback();
    assert.strictEqual(fs.readFileSync(path.join(root, 'src', 'a.js'), 'utf8'), 'old a');
    assert.strictEqual(fs.readFileSync(path.join(root, 'src', 'gone.js'), 'utf8'), 'old gone');
    assert.ok(!fs.existsSync(path.join(root, 'src', 'new.js')));
    assert.deepStrictEqual(fs.readdirSync(root).filter(n => n.startsWith('.update')), []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('no update check while the repository owner is not configured', async () => {
  const r = await checkForUpdate({ proxy: { host: '127.0.0.1', port: 9050 }, url: 'https://raw.githubusercontent.com/OWNER/detour/main/update.json' });
  assert.strictEqual(r.status, 'disabled');
});

const PGP_FIXTURE = {
  publicKey: 'MCowBQYDK2VwAyEAheMsC0XPbEhfbIG1S1g64iEwifAbO+3otrWruiKuMew=',
  version: '2.0.0',
  sha256: 'ab'.repeat(32),
  signatures: {
    SHA256: 'iJEEABYIADkWIQQ4wG2unNSSQB/dAqySctxLGqvZ5AUCaybcXhsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMiwyLDEACgkQknLcSxqr2eQ0vAEAh9DyUaRu9f3r/AavM9X4kzGaF5teASxhj+R/QjUvW0QBALIHwILhsvnrdvHM31eDmqn+jtMvKUgCovQdA4x5DRgM',
    SHA512: 'iJEEABYKADkWIQQ4wG2unNSSQB/dAqySctxLGqvZ5AUCaybcXhsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMiwyLDEACgkQknLcSxqr2eTRAgEArV5SdQ3KGppx34Vq4kumQf7AHKYH1+5HRhJ5egY3bJUBAII2LGiQBUa1X3lQceUvUgRvqWwca1X6PZMtQ3DyfFYA',
  },
};

test('updates signed with GPG (OpenPGP detached signatures made by a real gpg) are verified', () => {
  const { publicKey, version, sha256, signatures } = PGP_FIXTURE;
  const manifest = signature => ({ version, url: 'https://example.com/x.tgz', sha256, signature });
  for (const signature of Object.values(signatures)) verifyManifest(manifest(signature), publicKey);

  const good = signatures.SHA512;
  assert.throws(() => verifyManifest({ ...manifest(good), version: '2.0.1' }, publicKey), /invalid signature/);
  assert.throws(() => verifyManifest({ ...manifest(good), sha256: 'cd'.repeat(32) }, publicKey), /invalid signature/);
  const other = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  assert.throws(() => verifyManifest(manifest(good), other), /invalid signature/);

  const raw = Buffer.from(good, 'base64');
  const hashedLen = raw.readUInt16BE(2 + 4);
  const unhashedStart = 2 + 6 + hashedLen + 2;
  const unhashedEnd = unhashedStart + raw.readUInt16BE(unhashedStart - 2);
  for (let i = 0; i < raw.length; i++) {
    if (i >= unhashedStart && i < unhashedEnd) continue;
    const bad = Buffer.from(raw);
    bad[i] ^= 0x01;
    assert.throws(() => verifyManifest(manifest(bad.toString('base64')), publicKey), /invalid signature/, `flipping byte ${i} must invalidate it`);
  }
  for (const junk of ['', 'AAAA', raw.subarray(0, 40).toString('base64'), Buffer.concat([raw, raw]).toString('base64')]) {
    assert.throws(() => verifyManifest(manifest(junk), publicKey), /invalid signature/);
  }
});

test('release script: builds a manifest the updater accepts, and refuses a signature from the wrong key', () => {
  const { buildManifest } = require('../scripts/release');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const tgz = e2eTgz({ 'package/package.json': '{"version":"2.0.0"}', 'package/bin/detour.js': '// cli' });
  const url = 'https://example.com/detour-2.0.0.tgz';
  const sign = message => crypto.sign(null, message, privateKey);

  const manifest = buildManifest({ tgz, version: '2.0.0', url, sign, publicKey: pub });
  assert.deepStrictEqual(Object.keys(manifest), ['version', 'url', 'sha256', 'signature']);
  assert.strictEqual(manifest.sha256, crypto.createHash('sha256').update(tgz).digest('hex'));
  verifyManifest(manifest, pub);

  assert.throws(() => buildManifest({ tgz, version: '2.0.0', url, sign }), /does not match the release public key/);
  assert.throws(() => buildManifest({ tgz, version: '2.0.1', url, sign, publicKey: pub }), /expected 2\.0\.1/);
});
