'use strict';

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { httpsGet } = require('./http');
const { compareVersions } = require('./tor-hook');
const pkg = require('../package.json');

const RELEASE_PUBLIC_KEY = 'MCowBQYDK2VwAyEAtmluCeJaGxeEpvNUqnJLL9btZzkBz0kDlkwq2zSTveQ=';
const RELEASE_GPG_KEY = '73C230FA5E45F859CE1BC3246EC4722901B9B312';
const ROOT = path.resolve(__dirname, '..');
const MANAGED_DIRS = ['bin', 'src'];


const signedMessage = (version, sha256) => Buffer.from(`detour\n${version}\n${sha256}`, 'utf8');

const PGP_HASH = { 8: 'sha256', 9: 'sha384', 10: 'sha512' };
const PGP_EDDSA = 22;

function parsePgpSignature(buf) {
  let off = 0;
  const first = buf[off++];
  if (!(first & 0x80)) throw new Error('not an OpenPGP packet');
  let tag;
  let len;
  if (first & 0x40) {
    tag = first & 0x3f;
    const l = buf[off++];
    if (l < 192) len = l;
    else if (l < 224) len = ((l - 192) << 8) + buf[off++] + 192;
    else if (l === 255) { len = buf.readUInt32BE(off); off += 4; } else throw new Error('unsupported OpenPGP packet length');
  } else {
    tag = (first >> 2) & 0x0f;
    const kind = first & 3;
    if (kind === 0) len = buf[off++];
    else if (kind === 1) { len = buf.readUInt16BE(off); off += 2; } else if (kind === 2) { len = buf.readUInt32BE(off); off += 4; } else throw new Error('unsupported OpenPGP packet length');
  }
  const body = buf.subarray(off, off + len);
  if (tag !== 2 || body.length !== len || off + len !== buf.length) throw new Error('not a single OpenPGP signature');
  if (body[0] !== 4 || body[1] !== 0x00 || body[2] !== PGP_EDDSA || !PGP_HASH[body[3]]) throw new Error('unsupported OpenPGP signature');
  const hashedEnd = 6 + body.readUInt16BE(4);
  let p = hashedEnd + 2 + body.readUInt16BE(hashedEnd);
  const left16 = body.subarray(p, p + 2);
  p += 2;
  const mpi = () => {
    const size = (body.readUInt16BE(p) + 7) >> 3;
    const value = body.subarray(p + 2, p + 2 + size);
    p += 2 + size;
    if (size > 32 || value.length !== size) throw new Error('malformed OpenPGP signature');
    return Buffer.concat([Buffer.alloc(32 - size), value]);
  };
  const signature = Buffer.concat([mpi(), mpi()]);
  if (p !== body.length) throw new Error('malformed OpenPGP signature');
  return { hash: PGP_HASH[body[3]], hashed: body.subarray(0, hashedEnd), left16, signature };
}

function verifyPgpSignature(message, packet, key) {
  const sig = parsePgpSignature(packet);
  const trailer = Buffer.alloc(6);
  trailer[0] = 4;
  trailer[1] = 0xff;
  trailer.writeUInt32BE(sig.hashed.length, 2);
  const digest = crypto.createHash(sig.hash).update(message).update(sig.hashed).update(trailer).digest();
  return digest.subarray(0, 2).equals(sig.left16) && crypto.verify(null, digest, key, sig.signature);
}

function verifyManifest(m, publicKey = RELEASE_PUBLIC_KEY) {
  if (!m || typeof m.version !== 'string' || typeof m.url !== 'string' || !/^[0-9a-f]{64}$/.test(m.sha256 || '') || typeof m.signature !== 'string') {
    throw new Error('invalid update manifest');
  }
  const key = crypto.createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' });
  const message = signedMessage(m.version, m.sha256);
  const signature = Buffer.from(m.signature, 'base64');
  let ok = false;
  try {
    ok = signature.length === 64 ? crypto.verify(null, message, key, signature) : verifyPgpSignature(message, signature, key);
  } catch (_) { }
  if (!ok) throw new Error('invalid signature');
}

function untar(tgz) {
  const tar = zlib.gunzipSync(tgz);
  const files = {};
  let off = 0;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every(b => b === 0)) break;
    const str = (s, e) => h.subarray(s, e).toString('utf8').replace(/\0.*$/s, '');
    const name = (str(345, 500) ? `${str(345, 500)}/` : '') + str(0, 100);
    const size = parseInt(str(124, 136).trim() || '0', 8);
    const type = String.fromCharCode(h[156] || 48);
    off += 512;
    if (type === '0') files[name] = Buffer.from(tar.subarray(off, off + size));
    off += Math.ceil(size / 512) * 512;
  }
  return files;
}

function packageFiles(tgz) {
  const out = {};
  for (const [name, data] of Object.entries(untar(tgz))) {
    if (!name.startsWith('package/')) continue;
    const rel = path.posix.normalize(name.slice('package/'.length));
    if (!rel || rel.startsWith('..') || path.posix.isAbsolute(rel)) throw new Error(`unsafe path in update: ${name}`);
    out[rel] = data;
  }
  if (!out['package.json'] || !out['bin/detour.js']) throw new Error('update package is incomplete');
  return out;
}

function listFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...listFiles(p));
    else out.push(p);
  }
  return out;
}

function applyFiles(files, root = ROOT) {
  const backup = path.join(root, `.update-backup-${process.pid}`);
  const targets = new Set([
    ...MANAGED_DIRS.flatMap(dir => listFiles(path.join(root, dir))),
    ...Object.keys(files).map(rel => path.join(root, ...rel.split('/'))),
  ]);
  const existed = [...targets].filter(f => fs.existsSync(f));
  fs.rmSync(backup, { recursive: true, force: true });
  for (const f of existed) {
    const b = path.join(backup, path.relative(root, f));
    fs.mkdirSync(path.dirname(b), { recursive: true });
    fs.copyFileSync(f, b);
  }
  const rollback = () => {
    for (const f of targets) if (!existed.includes(f)) fs.rmSync(f, { force: true });
    for (const f of existed) {
      fs.mkdirSync(path.dirname(f), { recursive: true });
      fs.copyFileSync(path.join(backup, path.relative(root, f)), f);
    }
    fs.rmSync(backup, { recursive: true, force: true });
  };
  const commit = () => fs.rmSync(backup, { recursive: true, force: true });
  try {
    const keep = new Set(Object.keys(files).map(rel => path.join(root, ...rel.split('/'))));
    for (const f of existed) if (!keep.has(f)) fs.rmSync(f);
    for (const [rel, data] of Object.entries(files)) {
      const dst = path.join(root, ...rel.split('/'));
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.writeFileSync(dst, data);
    }
  } catch (e) {
    rollback();
    throw e;
  }
  return { commit, rollback };
}

async function checkForUpdate({ proxy, url = process.env.SESSION_TOR_UPDATE_URL || pkg.updateUrl, current = pkg.version, publicKey, log = () => {} } = {}) {
  if (!proxy || !url || url.includes('/OWNER/')) return { status: 'disabled' };
  let manifest;
  try {
    manifest = JSON.parse((await httpsGet(url, proxy, { maxBytes: 64 * 1024 })).toString('utf8'));
  } catch (e) {
    log(`update check failed: ${e.message}`);
    return { status: 'error', error: e.message };
  }
  if (!manifest || compareVersions(manifest.version, current) <= 0) return { status: 'current' };
  const reject = reason => {
    log(`update ${manifest.version} REJECTED: ${reason}`);
    return { status: 'rejected', version: manifest.version, error: reason };
  };
  try {
    verifyManifest(manifest, publicKey);
  } catch (e) {
    return reject(e.message);
  }
  let tgz;
  try {
    tgz = await httpsGet(manifest.url, proxy, { maxBytes: 20 * 1024 * 1024 });
  } catch (e) {
    log(`update ${manifest.version} download failed: ${e.message}`);
    return { status: 'failed', version: manifest.version, error: `download failed (${e.message})` };
  }
  if (crypto.createHash('sha256').update(tgz).digest('hex') !== manifest.sha256) {
    return reject('the downloaded package does not match the signed checksum');
  }
  try {
    const files = packageFiles(tgz);
    const newPkg = JSON.parse(files['package.json'].toString('utf8'));
    if (newPkg.version !== manifest.version) return reject('the package version does not match the signed version');
    return { status: 'available', version: manifest.version, files };
  } catch (e) {
    return reject(e.message);
  }
}

module.exports = { checkForUpdate, applyFiles, packageFiles, untar, verifyManifest, compareVersions, signedMessage, RELEASE_PUBLIC_KEY, RELEASE_GPG_KEY };
