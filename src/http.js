'use strict';

const tls = require('tls');
const { socksConnect } = require('./tor-hook');

function requestOnce(url, proxy, { timeoutMs, maxBytes }) {
  const u = new URL(url);
  if (u.protocol !== 'https:') return Promise.reject(new Error(`refusing non-https URL ${url}`));
  return new Promise((resolve, reject) => {
    let sock = null;
    let done = false;
    const finish = (err, val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (sock) sock.destroy();
      if (err) reject(err); else resolve(val);
    };
    const timer = setTimeout(() => finish(new Error('timeout')), timeoutMs);
    socksConnect(u.hostname, Number(u.port) || 443, (err, raw) => {
      if (err) return finish(err);
      sock = tls.connect({ socket: raw, servername: u.hostname });
      raw.resume();
      const chunks = [];
      let size = 0;
      sock.on('secureConnect', () => sock.write(
        `GET ${u.pathname}${u.search} HTTP/1.0\r\nHost: ${u.hostname}\r\nUser-Agent: detour\r\nAccept: */*\r\n\r\n`));
      sock.on('data', d => {
        size += d.length;
        if (size > maxBytes) return finish(new Error('response too large'));
        chunks.push(d);
      });
      sock.on('end', () => {
        const res = Buffer.concat(chunks);
        const sep = res.indexOf('\r\n\r\n');
        if (sep < 0) return finish(new Error('malformed HTTP response'));
        const head = res.subarray(0, sep).toString('latin1').split('\r\n');
        const status = Number((head[0].match(/^HTTP\/1\.\d (\d{3})/) || [])[1]);
        const headers = {};
        for (const line of head.slice(1)) {
          const i = line.indexOf(':');
          if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
        }
        finish(null, { status, headers, body: res.subarray(sep + 4) });
      });
      sock.on('error', e => finish(e));
    }, proxy);
  });
}

async function httpsGet(url, proxy, { timeoutMs = 60000, maxBytes = 20 * 1024 * 1024, redirects = 5 } = {}) {
  let current = url;
  for (let i = 0; i <= redirects; i++) {
    const res = await requestOnce(current, proxy, { timeoutMs, maxBytes });
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.location) {
      current = new URL(res.headers.location, current).toString();
      continue;
    }
    if (res.status !== 200) throw new Error(`HTTP ${res.status || 'error'} for ${current}`);
    return res.body;
  }
  throw new Error('too many redirects');
}

module.exports = { httpsGet };
