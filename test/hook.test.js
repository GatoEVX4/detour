'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const net = require('net');
const path = require('path');
const http = require('http');
const https = require('https');

const fixtures = path.join(__dirname, 'fixtures');
const cert = fs.readFileSync(path.join(fixtures, 'localhost.crt'));
const key = fs.readFileSync(path.join(fixtures, 'localhost.key'));

function fakeSocks() {
  const seen = [];
  const server = net.createServer(c => {
    c.on('error', () => {});
    c.once('data', () => {
      c.write(Buffer.from([5, 0]));
      c.once('data', r => {
        let host;
        let off;
        if (r[3] === 1) { host = [...r.subarray(4, 8)].join('.'); off = 8; } else { host = r.subarray(5, 5 + r[4]).toString(); off = 5 + r[4]; }
        const port = r.readUInt16BE(off);
        seen.push({ host, port, atyp: r[3] });
        const up = net.connect(port, host === 'localhost' ? '127.0.0.1' : host, () => {
          c.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
          c.pipe(up);
          up.pipe(c);
        });
        up.on('error', () => {
          if (c.writableEnded || c.destroyed) c.destroy();
          else c.end(Buffer.from([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]));
        });
      });
    });
  });
  return { server, seen };
}

const listen = s => new Promise(r => s.listen(0, '127.0.0.1', () => r(s.address().port)));

function get(mod, url, opts = {}) {
  return new Promise((resolve, reject) => {
    mod.get(url, opts, res => {
      let body = '';
      res.on('data', d => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    }).on('error', reject);
  });
}

test('tor-hook routes http and https through SOCKS5', async t => {
  const socks = fakeSocks();
  const socksPort = await listen(socks.server);
  const httpSrv = http.createServer((q, s) => s.end('plain'));
  const httpPort = await listen(httpSrv);
  const httpsSrv = https.createServer({ cert, key }, (q, s) => s.end('secure'));
  const httpsPort = await listen(httpsSrv);
  t.after(() => { socks.server.close(); httpSrv.close(); httpsSrv.close(); });

  process.env.SESSION_TOR_SOCKS = `127.0.0.1:${socksPort}`;
  require('../src/tor-hook').install('test');

  await t.test('plain http, hostname resolved by the proxy', async () => {
    const r = await get(http, `http://localhost:${httpPort}/`, { agent: new http.Agent() });
    assert.strictEqual(r.body, 'plain');
    assert.deepStrictEqual(socks.seen.at(-1), { host: 'localhost', port: httpPort, atyp: 3 });
  });

  await t.test('https with a custom agent keeps its TLS options (ca)', async () => {
    const r = await get(https, `https://localhost:${httpsPort}/`, { agent: new https.Agent({ ca: cert }) });
    assert.strictEqual(r.body, 'secure');
    assert.strictEqual(socks.seen.at(-1).host, 'localhost');
  });

  await t.test('https certificate validation still enforced', async () => {
    await assert.rejects(get(https, `https://localhost:${httpsPort}/`, { agent: new https.Agent() }), /self[- ]signed|unable to verify/i);
  });

  await t.test('rejectUnauthorized:false agents (Session snode agent) work, IP literal sent as IPv4', async () => {
    const r = await get(https, `https://127.0.0.1:${httpsPort}/`, { agent: new https.Agent({ rejectUnauthorized: false }) });
    assert.strictEqual(r.body, 'secure');
    assert.deepStrictEqual(socks.seen.at(-1), { host: '127.0.0.1', port: httpsPort, atyp: 1 });
  });

  await t.test('locked mode: every request fails without touching the proxy', async () => {
    const before = socks.seen.length;
    process.env.SESSION_TOR_LOCKED = '1';
    try {
      await assert.rejects(get(http, `http://localhost:${httpPort}/`, { agent: new http.Agent() }), /network blocked/);
      await assert.rejects(get(https, `https://localhost:${httpsPort}/`, { agent: new https.Agent({ ca: cert }) }), /network blocked/);
    } finally {
      delete process.env.SESSION_TOR_LOCKED;
    }
    assert.strictEqual(socks.seen.length, before);
  });

  await t.test('locked mode: only the dedicated install agent gets through, and still via the proxy', async () => {
    process.env.SESSION_TOR_LOCKED = '1';
    try {
      await assert.rejects(get(https, `https://localhost:${httpsPort}/`, { agent: new https.Agent({ ca: cert }) }), /network blocked/);
      const installAgent = new https.Agent({ ca: cert });
      installAgent.detourInstall = true;
      const before = socks.seen.length;
      const r = await get(https, `https://localhost:${httpsPort}/`, { agent: installAgent });
      assert.strictEqual(r.body, 'secure');
      assert.strictEqual(socks.seen.length, before + 1);
    } finally {
      delete process.env.SESSION_TOR_LOCKED;
    }
  });

  await t.test('no agent flag bypasses the proxy any more', async () => {
    const before = socks.seen.length;
    const agent = new https.Agent({ ca: cert });
    agent.detourDirect = true;
    const r = await get(https, `https://localhost:${httpsPort}/`, { agent });
    assert.strictEqual(r.body, 'secure');
    assert.strictEqual(socks.seen.length, before + 1);
  });

  await t.test('guard: direct TCP and TLS to a remote host are refused', async () => {
    const tls = require('tls');
    const fail = s => new Promise(resolve => s.once('error', resolve));
    assert.match((await fail(net.connect(443, '203.0.113.7'))).message, /bypass Tor/);
    assert.match((await fail(net.connect({ host: 'example.com', port: 80 }))).message, /bypass Tor/);
    assert.match((await fail(net.createConnection(80, 'example.com'))).message, /bypass Tor/);
    assert.match((await fail(tls.connect({ host: 'example.com', port: 443 }))).message, /bypass Tor/);
    assert.match((await fail(tls.connect(443, 'example.com'))).message, /bypass Tor/);
  });

  await t.test('guard: a request that brings its own createConnection cannot go direct', async () => {
    const before = socks.seen.length;
    await assert.rejects(get(http, 'http://example.com/', { createConnection: o => net.connect(o.port || 80, o.host) }), /bypass Tor/);
    assert.strictEqual(socks.seen.length, before);
  });

  await t.test('guard: global fetch (undici) cannot go direct', { skip: typeof fetch !== 'function' }, async () => {
    await assert.rejects(fetch('http://203.0.113.7/'), e => /bypass Tor/.test(String(e.cause && (e.cause.message || e.cause)) + e.message));
  });

  await t.test('guard: loopback and local pipes still work', async () => {
    const srv = net.createServer(c => c.end('ok'));
    const port = await listen(srv);
    try {
      const body = await new Promise((resolve, reject) => {
        let b = '';
        net.connect(port, '127.0.0.1').on('data', d => { b += d; }).on('end', () => resolve(b)).on('error', reject);
      });
      assert.strictEqual(body, 'ok');
    } finally { srv.close(); }
  });

  await t.test('guard: UDP is refused', async () => {
    const dgram = require('dgram');
    const sock = dgram.createSocket('udp4');
    try {
      const err = await new Promise(resolve => sock.send(Buffer.from('x'), 53, '203.0.113.7', resolve));
      assert.match(err.message, /UDP/);
    } finally { sock.close(); }
  });

  await t.test('guard: DNS queries are refused, local names still resolve', async () => {
    const dns = require('dns');
    const lookup = name => new Promise(resolve => dns.lookup(name, (err, addr) => resolve({ err, addr })));
    assert.match((await lookup('example.com')).err.message, /DNS/);
    assert.ok((await lookup('localhost')).addr);
    assert.strictEqual((await lookup('203.0.113.7')).addr, '203.0.113.7');
    await assert.rejects(dns.promises.lookup('example.com'), /DNS/);
    await assert.rejects(dns.promises.resolve4('example.com'), /DNS/);
    const resolved = await new Promise(resolve => dns.resolve4('example.com', resolve));
    assert.match(resolved.message, /DNS/);
    const viaResolver = await new Promise(resolve => new dns.Resolver().resolveTxt('example.com', resolve));
    assert.match(viaResolver.message, /DNS/);
  });

  await t.test('SOCKS request encodes IPv4-mapped IPv6 addresses', () => {
    const { buildConnectRequest } = require('../src/tor-hook');
    const req = buildConnectRequest('::ffff:1.2.3.4', 443);
    assert.strictEqual(req[3], 4);
    assert.deepStrictEqual([...req.subarray(14, 20)], [0xff, 0xff, 1, 2, 3, 4]);
  });

  await t.test('checkIsTor reports "error" when the proxy is unreachable', async () => {    const { checkIsTor } = require('../src/tor-hook');
    assert.strictEqual(await checkIsTor({ host: '127.0.0.1', port: 1 }, 5000), 'error');
  });

  await t.test('proxy probe: answers for a live SOCKS5 proxy, not for a dead port or a non-SOCKS server', async () => {
    const { proxyAnswers } = require('../src/tor-hook');
    assert.strictEqual(await proxyAnswers({ host: '127.0.0.1', port: socksPort }), true);
    assert.strictEqual(await proxyAnswers({ host: '127.0.0.1', port: 1 }), false);
    assert.strictEqual(await proxyAnswers({ host: '127.0.0.1', port: httpPort }, 1500), false);
  });

  await t.test('traffic reports: a dead proxy is told apart from a failed destination', async () => {
    const { watchSocks, socksConnect } = require('../src/tor-hook');
    const events = [];
    const stop = watchSocks(e => events.push(e));
    const attempt = (port, proxy, opts) => new Promise(resolve => socksConnect('127.0.0.1', port, (err, sock) => { if (sock) sock.destroy(); resolve(err); }, proxy, opts));
    try {
      await attempt(httpPort);
      await attempt(1);
      await attempt(httpPort, { host: '127.0.0.1', port: 1 });
      await attempt(httpPort, { host: '127.0.0.1', port: 1 }, { quiet: true });
    } finally { stop(); }
    assert.deepStrictEqual(events, [{ ok: true, proxyDown: false }, { ok: false, proxyDown: false }, { ok: false, proxyDown: true }]);
  });

  await t.test('fail-closed: proxy down means error, never a direct connection', async () => {
    const before = socks.seen.length;
    process.env.SESSION_TOR_SOCKS = '127.0.0.1:1';
    await assert.rejects(get(http, `http://localhost:${httpPort}/`, { agent: new http.Agent() }), /SOCKS5 proxy/);
    assert.strictEqual(socks.seen.length, before);
    process.env.SESSION_TOR_SOCKS = `127.0.0.1:${socksPort}`;
  });
});
