'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const BLOCK_SIZE = 4 * 1024 * 1024;

function readHeader(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(16);
    fs.readSync(fd, head, 0, 16, 0);
    if (head.readUInt32LE(0) !== 4) throw new Error(`${file}: not an asar archive`);
    const headerPickleSize = head.readUInt32LE(4);
    const jsonLen = head.readUInt32LE(12);
    const json = Buffer.alloc(jsonLen);
    fs.readSync(fd, json, 0, jsonLen, 16);
    return { header: JSON.parse(json.toString('utf8')), dataOffset: 8 + headerPickleSize };
  } finally {
    fs.closeSync(fd);
  }
}

function splitPath(p) {
  return p.replace(/\\/g, '/').split('/').filter(Boolean);
}

function getEntry(header, p) {
  let node = header;
  for (const seg of splitPath(p)) {
    if (!node.files || !Object.prototype.hasOwnProperty.call(node.files, seg)) return null;
    node = node.files[seg];
  }
  return node;
}

function setEntry(header, p, entry) {
  const segs = splitPath(p);
  let node = header;
  for (const seg of segs.slice(0, -1)) {
    if (!node.files) throw new Error(`asar: ${p}: parent is not a directory`);
    if (!node.files[seg]) node.files[seg] = { files: {} };
    node = node.files[seg];
  }
  node.files[segs[segs.length - 1]] = entry;
}

function listFiles(header) {
  const out = [];
  (function walk(node, prefix) {
    for (const [name, e] of Object.entries(node.files || {})) {
      const p = prefix ? `${prefix}/${name}` : name;
      if (e.files) walk(e, p);
      else if (!e.link) out.push({ path: p, entry: e });
    }
  })(header, '');
  return out;
}

class Archive {
  constructor(file, { unpackedDir } = {}) {
    this.file = file;
    this.unpackedDir = unpackedDir || file.replace(/\.orig$/, '') + '.unpacked';
    const { header, dataOffset } = readHeader(file);
    this.header = header;
    this.dataOffset = dataOffset;
  }

  entry(p) { return getEntry(this.header, p); }
  has(p) { const e = this.entry(p); return !!e && !e.files; }
  files() { return listFiles(this.header); }

  read(p) {
    const e = this.entry(p);
    if (!e || e.files) throw new Error(`asar: no such file: ${p}`);
    if (e.unpacked) return fs.readFileSync(path.join(this.unpackedDir, ...splitPath(p)));
    const size = Number(e.size);
    const buf = Buffer.alloc(size);
    if (size === 0) return buf;
    const fd = fs.openSync(this.file, 'r');
    try {
      fs.readSync(fd, buf, 0, size, this.dataOffset + Number(e.offset));
    } finally {
      fs.closeSync(fd);
    }
    return buf;
  }
}

function integrity(buf) {
  const blocks = [];
  for (let i = 0; i < buf.length; i += BLOCK_SIZE) {
    blocks.push(crypto.createHash('sha256').update(buf.subarray(i, i + BLOCK_SIZE)).digest('hex'));
  }
  if (!blocks.length) blocks.push(crypto.createHash('sha256').update(Buffer.alloc(0)).digest('hex'));
  return {
    algorithm: 'SHA256',
    hash: crypto.createHash('sha256').update(buf).digest('hex'),
    blockSize: BLOCK_SIZE,
    blocks,
  };
}

function encodeHeader(header) {
  const json = Buffer.from(JSON.stringify(header), 'utf8');
  const pad = (4 - (json.length % 4)) % 4;
  const pickle = Buffer.alloc(8 + json.length + pad);
  pickle.writeUInt32LE(4 + json.length + pad, 0);
  pickle.writeUInt32LE(json.length, 4);
  json.copy(pickle, 8);
  const size = Buffer.alloc(8);
  size.writeUInt32LE(4, 0);
  size.writeUInt32LE(pickle.length, 4);
  return Buffer.concat([size, pickle]);
}

function writePatched(src, dest, changes) {
  const archive = new Archive(src);
  const header = JSON.parse(JSON.stringify(archive.header));
  const srcSize = fs.statSync(src).size;
  const dataSize = srcSize - archive.dataOffset;

  let appendAt = dataSize;
  const appended = [];
  for (const [p, content] of Object.entries(changes)) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    const old = getEntry(header, p);
    if (old && old.files) throw new Error(`asar: ${p} is a directory`);
    if (old && old.unpacked) throw new Error(`asar: ${p} is unpacked; refusing to change it`);
    const entry = { size: buf.length, offset: String(appendAt), integrity: integrity(buf) };
    if (old && old.executable) entry.executable = true;
    setEntry(header, p, entry);
    appended.push(buf);
    appendAt += buf.length;
  }

  const tmp = `${dest}.tmp-${process.pid}`;
  const out = fs.openSync(tmp, 'w');
  const inp = fs.openSync(src, 'r');
  try {
    fs.writeSync(out, encodeHeader(header));
    const chunk = Buffer.alloc(8 * 1024 * 1024);
    let pos = archive.dataOffset;
    while (pos < srcSize) {
      const n = fs.readSync(inp, chunk, 0, Math.min(chunk.length, srcSize - pos), pos);
      if (n <= 0) throw new Error('asar: short read');
      fs.writeSync(out, chunk, 0, n);
      pos += n;
    }
    for (const buf of appended) fs.writeSync(out, buf);
  } catch (e) {
    fs.closeSync(out);
    fs.closeSync(inp);
    fs.rmSync(tmp, { force: true });
    throw e;
  }
  fs.closeSync(out);
  fs.closeSync(inp);
  fs.renameSync(tmp, dest);
}

function unpackedSet(header) {
  return listFiles(header).filter(f => f.entry.unpacked).map(f => f.path).sort();
}

module.exports = { Archive, readHeader, writePatched, unpackedSet, listFiles, getEntry };
