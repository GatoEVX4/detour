'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const asar = () => import('@electron/asar');
const { Archive, writePatched, unpackedSet } = require('../src/asar');

async function makeArchive(dir) {
  const src = path.join(dir, 'src');
  fs.mkdirSync(path.join(src, 'ts', 'mains'), { recursive: true });
  fs.mkdirSync(path.join(src, 'native'), { recursive: true });
  fs.writeFileSync(path.join(src, 'package.json'), '{"version":"9.9.9"}');
  fs.writeFileSync(path.join(src, 'preload.js'), 'console.log("preload");\n');
  fs.writeFileSync(path.join(src, 'ts', 'mains', 'main_node.js'), '"use strict";\nmain();\n');
  fs.writeFileSync(path.join(src, 'native', 'thing.node'), Buffer.from([1, 2, 3, 4]));
  fs.writeFileSync(path.join(src, 'big.bin'), Buffer.alloc(5 * 1024 * 1024, 7));
  const file = path.join(dir, 'app.asar');
  await (await asar()).createPackageWithOptions(src, file, { unpack: '*.node' });
  return file;
}

test('writePatched replaces/adds files and keeps everything else', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-asar-'));
  try {
    const file = await makeArchive(dir);
    const before = new Archive(file);
    const out = path.join(dir, 'patched.asar');
    fs.symlinkSync(file + '.unpacked', out + '.unpacked', 'junction');

    writePatched(file, out, {
      'preload.js': 'patched();\n',
      'new/dir/hook.js': 'hook();\n',
    });

    const after = new Archive(out);
    assert.strictEqual(after.read('preload.js').toString(), 'patched();\n');
    assert.strictEqual(after.read('new/dir/hook.js').toString(), 'hook();\n');
    assert.strictEqual(after.read('ts/mains/main_node.js').toString(), '"use strict";\nmain();\n');
    assert.deepStrictEqual(after.read('big.bin'), before.read('big.bin'));
    assert.deepStrictEqual(unpackedSet(after.header), unpackedSet(before.header));
    assert.deepStrictEqual(unpackedSet(after.header), ['native/thing.node']);
    assert.deepStrictEqual([...after.read('native/thing.node')], [1, 2, 3, 4]);

    assert.strictEqual((await asar()).extractFile(out, 'preload.js').toString(), 'patched();\n');
    assert.strictEqual((await asar()).extractFile(out, path.join('new', 'dir', 'hook.js')).toString(), 'hook();\n');
    assert.strictEqual((await asar()).extractFile(out, 'package.json').toString(), '{"version":"9.9.9"}');
    assert.strictEqual(after.entry('preload.js').integrity.algorithm, 'SHA256');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});

test('writePatched refuses to touch unpacked files', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-asar-'));
  try {
    const file = await makeArchive(dir);
    assert.throws(() => writePatched(file, path.join(dir, 'x.asar'), { 'native/thing.node': 'x' }), /unpacked/);
    assert.ok(!fs.existsSync(path.join(dir, 'x.asar')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});
