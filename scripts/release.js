#!/usr/bin/env node
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { packageFiles, verifyManifest, signedMessage, RELEASE_PUBLIC_KEY, RELEASE_GPG_KEY } = require('../src/update');

const ROOT = path.resolve(__dirname, '..');

const HELP = `Build and sign a Detour release.

Usage
  node scripts/release.js [--gpg-key ID] [--out DIR]

  --gpg-key ID   GPG key to sign with (default: the Detour release key,
                 ${RELEASE_GPG_KEY})
  --out DIR      Where to put the package (default: dist)

GPG asks for the key's passphrase in its own window. The script packs the
current tree, signs it, checks the signature against the public key built
into src/update.js, and writes update.json. Nothing is uploaded.
`;

function gpgSign(message, keyId) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'detour-sign-'));
  try {
    const msg = path.join(dir, 'message');
    const sig = path.join(dir, 'message.sig');
    fs.writeFileSync(msg, message);
    execFileSync('gpg', ['--local-user', `${keyId}!`, '--digest-algo', 'SHA512', '--detach-sign', '--output', sig, msg], { stdio: ['ignore', 'inherit', 'inherit'] });
    return fs.readFileSync(sig);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

function buildManifest({ tgz, version, url, sign, publicKey = RELEASE_PUBLIC_KEY }) {
  const files = packageFiles(tgz);
  const packed = JSON.parse(files['package.json'].toString('utf8')).version;
  if (packed !== version) throw new Error(`the package says version ${packed}, expected ${version}`);
  const sha256 = crypto.createHash('sha256').update(tgz).digest('hex');
  const signature = Buffer.from(sign(signedMessage(version, sha256))).toString('base64');
  const manifest = { version, url, sha256, signature };
  try {
    verifyManifest(manifest, publicKey);
  } catch (e) {
    throw new Error('the signature does not match the release public key in src/update.js (wrong signing key?)');
  }
  return manifest;
}

function pack(outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const out = execFileSync(npm, ['pack', '--json', '--pack-destination', outDir], { cwd: ROOT, encoding: 'utf8', shell: process.platform === 'win32' });
  const info = JSON.parse(out.slice(out.indexOf('[')))[0];
  return { file: path.join(outDir, info.filename), entries: info.files.map(f => f.path) };
}

function main(argv) {
  const opt = { out: path.join(ROOT, 'dist'), gpgKey: RELEASE_GPG_KEY };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--gpg-key') opt.gpgKey = argv[++i];
    else if (argv[i] === '--out') opt.out = path.resolve(argv[++i]);
    else if (argv[i] === '-h' || argv[i] === '--help') return console.log(HELP);
    else throw new Error(`unknown option ${argv[i]}`);
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const repo = pkg.repository.url.replace(/^git\+/, '').replace(/\.git$/, '');
  const { file, entries } = pack(opt.out);
  const name = path.basename(file);
  console.log(`Signing Detour ${pkg.version} with GPG key ${opt.gpgKey} (GPG may ask for its passphrase)...`);
  const manifest = buildManifest({
    tgz: fs.readFileSync(file),
    version: pkg.version,
    url: `${repo}/releases/download/v${pkg.version}/${name}`,
    sign: message => gpgSign(message, opt.gpgKey),
  });
  fs.writeFileSync(path.join(ROOT, 'update.json'), JSON.stringify(manifest, null, 2) + '\n');

  console.log(`\nDetour ${pkg.version}`);
  console.log(`  package    ${file} (${entries.length} files)`);
  console.log(`  sha256     ${manifest.sha256}`);
  console.log('  signature  valid for the release public key');
  console.log('  update.json written\n');
  console.log('Next:');
  console.log(`  1. Create the GitHub release v${pkg.version} and attach ${name}`);
  console.log('  2. Commit and push update.json: that is what makes installed copies update');
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(`error: ${e.message}`);
    process.exit(1);
  }
}

module.exports = { buildManifest, gpgSign };
