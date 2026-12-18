'use strict';

const net = require('net');
const tls = require('tls');
const http = require('http');
const https = require('https');

const MARK = Symbol.for('detour-hook');

function proxyAddr() {
  const raw = process.env.SESSION_TOR_SOCKS || '127.0.0.1:9050';
  const i = raw.lastIndexOf(':');
  return { host: raw.slice(0, i), port: parseInt(raw.slice(i + 1), 10) };
}

function buildConnectRequest(host, port) {
  let addr;
  if (net.isIPv4(host)) {
    addr = Buffer.from([0x01, ...host.split('.').map(Number)]);
  } else if (net.isIPv6(host)) {
    const v4 = host.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
    const full = v4 ? `${v4[1]}${((+v4[2] << 8) | +v4[3]).toString(16)}:${((+v4[4] << 8) | +v4[5]).toString(16)}` : host;
    const parts = full.split('::');
    const head = parts[0] ? parts[0].split(':') : [];
    const tail = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
    const groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
    const b = Buffer.alloc(17);
    b[0] = 0x04;
    groups.forEach((g, idx) => b.writeUInt16BE(parseInt(g || '0', 16), 1 + idx * 2));
    addr = b;
  } else {
    const name = Buffer.from(host, 'utf8');
    if (name.length > 255) throw new Error('SOCKS5: hostname too long');
    addr = Buffer.concat([Buffer.from([0x03, name.length]), name]);
  }
  const p = Buffer.alloc(2);
  p.writeUInt16BE(port);
  return Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addr, p]);
}

const SOCKS_TIMEOUT_MS = 120 * 1000;

const SOCKS_ERR = {
  1: 'general failure', 2: 'not allowed by ruleset', 3: 'network unreachable',
  4: 'host unreachable', 5: 'connection refused', 6: 'TTL expired',
  7: 'command not supported', 8: 'address type not supported',
};

const socksWatchers = new Set();

function watchSocks(fn) {
  socksWatchers.add(fn);
  return () => socksWatchers.delete(fn);
}

function socksConnect(host, port, cb, proxyOverride, { quiet = false } = {}) {
  const proxy = proxyOverride || proxyAddr();
  const sock = net.connect(proxy.port, proxy.host);
  let stage = 0;
  let buf = Buffer.alloc(0);
  let done = false;
  let answered = false;

  const finish = (err) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    if (!quiet) {
      for (const fn of socksWatchers) {
        try { fn({ ok: !err, proxyDown: !!err && !answered }); } catch (_) { }
      }
    }
    sock.removeListener('data', onData);
    sock.removeListener('error', onErr);
    sock.removeListener('close', onClose);
    if (err) {
      sock.destroy();
      cb(err);
    } else {
      cb(null, sock);
    }
  };
  const onErr = (e) => finish(new Error(`SOCKS5 proxy ${proxy.host}:${proxy.port} error: ${e.message}`));
  const onClose = () => finish(new Error('SOCKS5 proxy closed connection'));
  const timer = setTimeout(() => finish(new Error(`SOCKS5 connect to ${host}:${port} timed out`)), SOCKS_TIMEOUT_MS);
  if (timer.unref) timer.unref();

  const onData = (chunk) => {
    answered = true;
    buf = Buffer.concat([buf, chunk]);
    try {
      if (stage === 0) {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) return finish(new Error('SOCKS5: auth method rejected'));
        buf = buf.subarray(2);
        stage = 1;
        sock.write(buildConnectRequest(host, port));
      }
      if (stage === 1) {
        if (buf.length < 5) return;
        if (buf[1] !== 0x00) {
          return finish(new Error(`SOCKS5 connect to ${host}:${port} failed: ${SOCKS_ERR[buf[1]] || buf[1]}`));
        }
        const atyp = buf[3];
        const len = atyp === 0x01 ? 4 + 4 + 2 : atyp === 0x04 ? 4 + 16 + 2 : 4 + 1 + buf[4] + 2;
        if (buf.length < len) return;
        const rest = buf.subarray(len);
        sock.pause();
        if (rest.length) sock.unshift(rest);
        finish(null);
      }
    } catch (e) {
      finish(e);
    }
  };

  sock.on('data', onData);
  sock.on('error', onErr);
  sock.on('close', onClose);
  sock.once('connect', () => sock.write(Buffer.from([0x05, 0x01, 0x00])));
}

const isLocked = () => process.env.SESSION_TOR_LOCKED === '1';
const lockedError = () => Object.assign(new Error('detour: network blocked, this Session version is not verified'), { code: 'EHOSTUNREACH' });
const blockedError = what => Object.assign(new Error(`detour: blocked ${what} (it would bypass Tor)`), { code: 'EHOSTUNREACH' });

function isLoopback(host) {
  const h = String(host || 'localhost').toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '::1' || h === '0:0:0:0:0:0:0:1' || /^(::ffff:)?127(\.\d{1,3}){3}$/.test(h);
}

function connectTarget(args) {
  let a = args[0];
  if (Array.isArray(a)) a = a[0];
  if (a && typeof a === 'object') return a.path ? null : { host: a.host || 'localhost', port: Number(a.port) };
  if (typeof a === 'string' && !/^\d+$/.test(a)) return null;
  return { host: typeof args[1] === 'string' ? args[1] : 'localhost', port: Number(a) };
}

function installGuards(log) {
  const dgram = require('dgram');
  const dns = require('dns');
  const reported = new Set();
  const report = what => {
    if (reported.has(what) || reported.size > 50) return;
    reported.add(what);
    log(`BLOCKED ${what}: it did not go through the Tor proxy`);
  };
  const toProxy = (host, port) => {
    const p = proxyAddr();
    return String(host).toLowerCase() === String(p.host).toLowerCase() && (port === undefined || Number(port) === p.port);
  };

  const rawConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function torGuardedConnect(...args) {
    const t = connectTarget(args);
    if (t && !isLoopback(t.host) && !toProxy(t.host, t.port)) {
      report(`direct TCP connection to ${t.host}:${t.port}`);
      process.nextTick(() => this.destroy(blockedError(`a direct connection to ${t.host}:${t.port}`)));
      return this;
    }
    return rawConnect.apply(this, args);
  };

  const refuseUdp = function torBlockedUdp(...args) {
    report('UDP traffic');
    const err = blockedError('UDP traffic');
    const cb = args[args.length - 1];
    if (typeof cb === 'function') process.nextTick(cb, err);
    else process.nextTick(() => this.emit('error', err));
  };
  dgram.Socket.prototype.send = refuseUdp;
  dgram.Socket.prototype.connect = refuseUdp;

  const localName = name => isLoopback(name) || net.isIP(String(name)) !== 0 || toProxy(name);
  const wrapCallback = (target, method, allow) => {
    const original = target[method];
    if (typeof original !== 'function') return;
    target[method] = function torGuardedDns(...args) {
      if (allow && allow(args[0])) return original.apply(this, args);
      report(`DNS query (${method}) for ${args[0]}`);
      const err = Object.assign(blockedError(`a DNS query for ${args[0]}`), { code: 'ENOTFOUND', hostname: args[0] });
      const cb = args[args.length - 1];
      if (typeof cb !== 'function') throw err;
      process.nextTick(cb, err);
      return {};
    };
  };
  const wrapPromise = (target, method, allow) => {
    const original = target[method];
    if (typeof original !== 'function') return;
    target[method] = function torGuardedDns(...args) {
      if (allow && allow(args[0])) return original.apply(this, args);
      report(`DNS query (${method}) for ${args[0]}`);
      return Promise.reject(Object.assign(blockedError(`a DNS query for ${args[0]}`), { code: 'ENOTFOUND', hostname: args[0] }));
    };
  };
  const resolverMethods = ['lookupService', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx',
    'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTlsa', 'resolveTxt', 'reverse'];
  wrapCallback(dns, 'lookup', localName);
  for (const m of resolverMethods) {
    wrapCallback(dns, m);
    if (dns.Resolver) wrapCallback(dns.Resolver.prototype, m);
  }
  if (dns.promises) {
    wrapPromise(dns.promises, 'lookup', localName);
    for (const m of resolverMethods) {
      wrapPromise(dns.promises, m);
      if (dns.promises.Resolver) wrapPromise(dns.promises.Resolver.prototype, m);
    }
  }
}

function install(tag, opts = {}) {
  if (globalThis[MARK]) return;
  globalThis[MARK] = true;

  const log = (...a) => {
    try { (globalThis.window && window.log ? window.log.info : console.log)('[tor-hook]', ...a); } catch (_) { }
  };

  installGuards(log);

  http.Agent.prototype.createConnection = function torHttpConnection(options, cb) {
    if (isLocked() && !this.detourInstall) return cb(lockedError());
    const host = options.host || options.hostname || 'localhost';
    const port = Number(options.port) || 80;
    socksConnect(host, port, (err, sock) => {
      if (err) return cb(err);
      sock.resume();
      cb(null, sock);
    });
  };

  https.Agent.prototype.createConnection = function torHttpsConnection(options, cb) {
    if (isLocked() && !this.detourInstall) return cb(lockedError());
    const host = options.host || options.hostname || 'localhost';
    const port = Number(options.port) || 443;
    socksConnect(host, port, (err, raw) => {
      if (err) return cb(err);
      const tlsOpts = { ...options, socket: raw };
      delete tlsOpts.agent;
      delete tlsOpts.path;
      delete tlsOpts._agentKey;
      if (!tlsOpts.servername && !net.isIP(host)) tlsOpts.servername = host;
      let s;
      try {
        s = tls.connect(tlsOpts);
      } catch (e) {
        raw.destroy();
        return cb(e);
      }
      raw.resume();
      cb(null, s);
    });
  };

  const p = proxyAddr();
  log(`installed in ${tag || 'process'}; SOCKS5 ${p.host}:${p.port}${isLocked() ? ' (LOCKED: unsupported Session version)' : ''}`);
  if (opts.ui) {
    if (isLocked()) showUnsupportedNotice();
    else { markTorInUi(log); watchSessionUpdates(); }
    showToasts();
  }
}

const ONION_PROBES = [
  '2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion',
  'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion',
];

function reachesOnion(proxy, timeoutMs) {
  return new Promise(resolve => {
    let pending = ONION_PROBES.length;
    let settled = false;
    const settle = v => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(v);
    };
    const timer = setTimeout(() => settle(false), timeoutMs);
    for (const host of ONION_PROBES) {
      socksConnect(host, 80, (err, sock) => {
        if (sock) sock.destroy();
        if (!err) return settle(true);
        if (--pending === 0) settle(false);
      }, proxy, { quiet: true });
    }
  });
}

async function checkIsTor(proxy, timeoutMs = 30000) {
  const result = await checkTorProject(proxy, timeoutMs);
  if (result !== 'error') return result;
  return (await reachesOnion(proxy, timeoutMs)) ? 'tor' : 'error';
}

function checkTorProject(proxy, timeoutMs) {
  return new Promise(resolve => {
    let sock = null;
    let finished = false;
    const finish = v => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      if (sock) sock.destroy();
      resolve(v);
    };
    const timer = setTimeout(() => finish('error'), timeoutMs);
    socksConnect('check.torproject.org', 443, (err, raw) => {
      if (err) return finish('error');
      sock = tls.connect({ socket: raw, servername: 'check.torproject.org' });
      raw.resume();
      let body = '';
      sock.on('secureConnect', () => sock.write(
        'GET /api/ip HTTP/1.1\r\nHost: check.torproject.org\r\nUser-Agent: detour\r\nConnection: close\r\n\r\n'));
      sock.on('data', d => { body += d; });
      sock.on('end', () => {
        const m = body.match(/"IsTor"\s*:\s*(true|false)/);
        finish(m ? (m[1] === 'true' ? 'tor' : 'not-tor') : 'error');
      });
      sock.on('error', () => finish('error'));
    }, proxy, { quiet: true });
  });
}

function proxyAnswers(proxy = proxyAddr(), timeoutMs = 3000) {
  return new Promise(resolve => {
    const sock = net.connect(proxy.port, proxy.host);
    let settled = false;
    const settle = v => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      resolve(v);
    };
    const timer = setTimeout(() => settle(false), timeoutMs);
    sock.once('connect', () => sock.write(Buffer.from([0x05, 0x01, 0x00])));
    sock.once('data', d => settle(d.length >= 2 && d[0] === 0x05 && d[1] === 0x00));
    sock.once('error', () => settle(false));
    sock.once('close', () => settle(false));
  });
}

const TOR_PURPLE = '#a259ff';
const NODE_GREEN = 'var(--button-path-default-color)';
const NODE_GREY = '#8a8a8a';
const RECHECK_OK_MS = 10 * 60 * 1000;
const RECHECK_ERR_MS = 60 * 1000;
const PROXY_PROBE_MS = 10 * 1000;

const BADGE = {
  checking: { text: 'Checking your Tor connection…', color: '#9a9a9a' },
  tor: { text: "You're on Tor", color: TOR_PURPLE },
  offline: { text: "Can't reach Tor, so Session is offline", color: '#e6a23c' },
  'not-tor': { text: "Careful: this proxy isn't Tor", color: '#ff4d4d' },
};

function badgeDetails(tool) {
  const details = document.createElement('div');
  details.style.cssText = 'white-space:nowrap;text-align:left;font-size:11px';
  const name = document.createElement('div');
  name.textContent = `Detour${tool.version ? ` v${tool.version}` : ''}`;
  name.style.opacity = '.75';
  details.append(name);
  if (tool.project) {
    const link = document.createElement('a');
    link.textContent = tool.project.replace(/^https:\/\//, '');
    link.href = '#';
    link.style.cssText = `color:${TOR_PURPLE};text-decoration:underline;cursor:pointer`;
    link.addEventListener('click', e => {
      e.preventDefault();
      require('electron').ipcRenderer.send('detour:action', 'open-project');
    });
    details.append(link);
  }
  return details;
}

function statusRow() {
  const row = document.createElement('div');
  row.style.cssText = 'display:flex;align-items:center;gap:8px;white-space:nowrap';
  const dot = document.createElement('span');
  dot.style.cssText = 'width:8px;height:8px;border-radius:50%;flex:none';
  const label = document.createElement('span');
  row.append(dot, label);
  const paint = state => {
    dot.style.background = BADGE[state].color;
    dot.style.boxShadow = `0 0 6px ${BADGE[state].color}`;
    label.textContent = BADGE[state].text;
  };
  return { row, paint };
}

const CARD_CSS = 'z-index:2147483645;padding:6px 12px;border-radius:6px;font-size:12px;font-family:var(--font-default, sans-serif);' +
  'line-height:1.4;cursor:default;background:var(--background-secondary-color, rgba(27,27,27,.92));color:var(--text-primary-color, #fff);' +
  'box-shadow:0 2px 10px rgba(0,0,0,.35)';

function buildCornerBadge(tool) {
  const el = document.createElement('div');
  el.id = 'detour-badge';
  el.style.cssText = `position:fixed;right:16px;bottom:16px;${CARD_CSS};transition:padding .2s ease`;
  const { row, paint } = statusRow();
  const details = badgeDetails(tool);
  details.style.cssText += ';max-height:0;max-width:0;opacity:0;overflow:hidden;padding-left:16px;' +
    'transition:max-height .2s ease, max-width .2s ease, opacity .2s ease, margin-top .2s ease';
  el.append(row, details);
  el.addEventListener('mouseenter', () => {
    Object.assign(details.style, { maxHeight: '48px', maxWidth: '360px', opacity: '1', marginTop: '6px' });
    el.style.padding = '10px 14px';
  });
  el.addEventListener('mouseleave', () => {
    Object.assign(details.style, { maxHeight: '0', maxWidth: '0', opacity: '0', marginTop: '0' });
    el.style.padding = '6px 12px';
  });
  document.body.append(el);
  return { el, paint };
}

const ONION_SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 32 32" aria-hidden="true">' +
  '<path fill="currentColor" d="M23.438 16.266c-1.016-.922-2.297-1.667-3.604-2.411c-.594-.328-2.417-1.755-1.786-3.781l-1.135-.479c1.786-2.771 4.115-5.51 6.969-8.073c-2.292.771-4.318 1.964-5.839 4.078c.896-1.875 2.354-3.724 3.964-5.599c-2.203 1.578-4.109 3.365-5.302 5.75l.833-3.339c-1.193 2.146-2.026 4.323-2.354 6.495l-1.755-.714l-.297.24c1.547 2.771.745 4.229-.031 4.74c-1.547 1.042-3.781 2.38-4.917 3.542c-2.146 2.208-2.771 4.292-2.563 7.063c.208 3.547 2.802 6.495 6.229 7.656c1.521.51 2.917.568 4.469.568c2.5 0 5.063-.656 6.943-2.234a8.73 8.73 0 0 0 3.156-6.703a9.17 9.17 0 0 0-2.979-6.797zm-4.74 11.833c-.12.536-.505 1.193-.979 1.786c.177-.328.328-.656.417-1.016c.745-2.651 1.073-3.87.714-6.792c-.057-.297-.177-1.25-.625-2.292c-.625-1.583-1.578-3.073-1.698-3.401c-.208-.505-.505-2.651-.536-4.109c.031 1.25.12 3.542.448 4.438c.089.302.953 1.641 1.578 3.276c.417 1.135.505 2.177.594 2.474c.302 1.344-.057 3.609-.531 5.75c-.151.776-.568 1.672-1.104 2.354c.297-.417.536-.953.714-1.578c.359-1.25.505-2.859.474-3.875c-.026-.594-.297-1.875-.745-3.036c-.266-.625-.656-1.281-.922-1.729c-.297-.448-.297-1.427-.417-2.563c.026 1.224-.089 1.849.208 2.714c.177.505.833 1.219 1.01 1.906c.271.922.536 1.938.51 2.563c0 .714-.031 2.026-.359 3.458c-.208 1.068-.688 1.995-1.458 2.589a3 3 0 0 0 .594-1.25c.12-.625.151-1.224.208-1.969a8 8 0 0 0-.146-2.292c-.24-1.073-.625-2.146-.807-2.891c.031.833.359 1.875.51 2.979c.115.807.057 1.609.026 2.323c-.026.833-.297 2.297-.656 3.01c-.359-.151-.474-.359-.714-.656c-.302-.385-.479-.802-.656-1.281a7 7 0 0 1-.391-1.219a4.1 4.1 0 0 1 .745-2.953c.625-.896.75-.953.953-1.995c-.297.922-.505 1.01-1.161 1.786c-.745.865-.859 2.115-.859 3.13c0 .417.177.896.328 1.344c.177.474.354.948.594 1.307c.177.297.417.505.625.656c-.776-.208-1.578-.505-2.083-.922c-1.25-1.078-2.354-2.891-2.505-4.5c-.12-1.313 1.073-3.219 2.771-4.172c1.432-.833 1.76-1.76 2.057-3.281c-.417 1.313-.833 2.448-2.208 3.13c-1.964 1.073-2.979 2.802-2.885 4.469c.146 2.115.979 3.578 2.682 4.74c.385.271.922.536 1.49.745c-2.12-.505-2.385-.802-3.099-1.635c0-.063-.182-.182-.182-.208c-.953-1.073-2.141-2.922-2.563-4.62c-.146-.594-.297-1.219-.115-1.818c.771-2.802 2.469-3.875 4.167-5.031c.422-.302.839-.568 1.224-.865c.953-.75 1.193-2.682 1.401-3.786c-.385 1.344-.807 3.01-1.552 3.547c-.385.297-.865.536-1.25.802c-1.755 1.193-3.516 2.328-4.318 5.214c-.182.75-.063 1.286.115 2c.448 1.755 1.641 3.661 2.656 4.797l.177.177a4.3 4.3 0 0 0 1.698 1.161a8 8 0 0 1-1.729-.625c-2.771-1.339-4.615-4.229-4.734-6.583c-.24-4.797 2.057-6.198 4.198-7.958c1.193-.979 2.865-1.458 3.818-3.214c.177-.391.297-1.224.057-2.12c-.089-.297-.536-1.37-.714-1.609l2.651 1.167c-.057 1.25-.089 2.26.146 3.188c.271 1.01 1.583 2.469 2.12 4.172c1.042 3.214.776 7.411.026 10.693z"/>' +
  '</svg>';

function buildPanelTag(tool) {
  const tag = document.createElement('div');
  tag.id = 'detour-tag';
  tag.setAttribute('aria-label', 'Detour');
  tag.innerHTML = ONION_SVG;
  tag.style.cssText = 'display:flex;align-items:center;justify-content:center;cursor:default;transition:color .2s ease, filter .2s ease';
  const card = document.createElement('div');
  card.id = 'detour-tag-card';
  card.style.cssText = `position:fixed;${CARD_CSS};padding:10px 14px;display:none;opacity:0;transition:opacity .15s ease`;
  card.append(badgeDetails(tool));
  document.body.append(card);
  let hideTimer = null;
  const open = () => {
    clearTimeout(hideTimer);
    card.style.display = 'block';
    const r = tag.getBoundingClientRect();
    card.style.left = `${Math.round(r.right + 12)}px`;
    card.style.top = `${Math.round(r.top + r.height / 2 - card.offsetHeight / 2)}px`;
    requestAnimationFrame(() => { card.style.opacity = '1'; });
  };
  const close = () => {
    hideTimer = setTimeout(() => { card.style.opacity = '0'; card.style.display = 'none'; }, 150);
  };
  for (const n of [tag, card]) {
    n.addEventListener('mouseenter', open);
    n.addEventListener('mouseleave', close);
  }
  const paint = state => {
    tag.style.color = BADGE[state].color;
    tag.style.filter = state === 'tor' ? `drop-shadow(0 0 4px ${BADGE[state].color})` : 'none';
  };
  return { el: tag, card, paint };
}

const PANEL_LIGHT = '[data-testid="path-light-container"][tabindex="0"]';

function torBadge() {
  if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') return () => {};
  let tool = {};
  try { tool = JSON.parse(process.env.SESSION_TOR_TOOL || '{}'); } catch { }
  let state = 'checking';
  let corner = null;
  let tag = null;
  const paintAll = () => { if (corner) corner.paint(state); if (tag) tag.paint(state); };
  const render = () => {
    const light = document.querySelector(PANEL_LIGHT);
    if (light) {
      if (corner) { corner.el.remove(); corner = null; }
      if (!tag) { tag = buildPanelTag(tool); tag.paint(state); }
      if (light.nextSibling !== tag.el) light.after(tag.el);
    } else {
      if (tag) { tag.el.remove(); tag.card.remove(); tag = null; }
      if (!corner) { corner = buildCornerBadge(tool); corner.paint(state); }
    }
  };
  let queued = false;
  const schedule = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; render(); });
  };
  whenDom(() => {
    new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
    render();
  });
  return next => { state = next; paintAll(); schedule(); };
}

function markTorInUi(log) {
  if (typeof document === 'undefined') return;
  const setBadge = torBadge();
  const tracker = trackTor({ onChange: setBadge, log });
  globalThis.__detourTorHop = true;
  globalThis.__detourTorDown = () => tracker.state() === 'offline';
  globalThis.__detourDotColor = role => pathDotColor(role, tracker.state());
  whenDom(tracker.start);
}

function pathDotColor(role, state) {
  if (role === 'tor') return BADGE[state].color;
  if (role === 'you' || state !== 'offline') return NODE_GREEN;
  return NODE_GREY;
}

function trackTor({ onChange, log = () => {}, check = checkIsTor, probe = proxyAnswers, watch = watchSocks,
  okMs = RECHECK_OK_MS, errMs = RECHECK_ERR_MS, probeMs = PROXY_PROBE_MS,
  timers = { setTimeout: (fn, ms) => setTimeout(fn, ms), clearTimeout: id => clearTimeout(id), setInterval: (fn, ms) => setInterval(fn, ms) } }) {
  let state = 'checking';
  let checking = false;
  let failures = 0;
  let next = null;
  const set = value => {
    if (state === value) return;
    state = value;
    onChange(value);
  };
  const schedule = ms => {
    timers.clearTimeout(next);
    next = timers.setTimeout(fullCheck, ms);
  };
  async function fullCheck() {
    if (checking) return;
    checking = true;
    let result = 'error';
    try { result = await check(); } catch (_) { }
    checking = false;
    if (result === 'error') {
      set('offline');
      log('Tor check failed: the proxy did not answer');
      schedule(Math.min(errMs * 2 ** failures++, okMs));
      return;
    }
    failures = 0;
    if (result === 'not-tor') log('proxy is NOT Tor');
    set(result);
    schedule(okMs);
  }
  const recheckNow = () => {
    failures = 0;
    fullCheck();
  };
  const start = () => {
    watch(ev => {
      if (ev.proxyDown) set('offline');
      else if (ev.ok && state === 'offline') recheckNow();
    });
    timers.setInterval(async () => {
      if (checking) return;
      if (!(await probe())) set('offline');
      else if (state === 'offline') recheckNow();
    }, probeMs);
    fullCheck();
  };
  return { start, state: () => state };
}

const TEXT = {
  brand: 'Detour',
  lockedTitle: "Hold on, this Session version isn't verified yet",
  lockedBody: v => `Session ${v} hasn't been checked with Detour yet, so it's staying offline for now.`,
  tested: v => `The latest version we've verified is ${v}.`,
  uninstall: 'Remove Detour',
  download: v => (v ? `Download Session ${v} myself` : 'Take me to the Session downloads'),
  installVersion: v => `Install Session ${v} for me`,
  checkingCompat: 'Making sure this is safe to install…',
  quit: 'Quit Session',
  uninstalling: 'Closing Session to remove Detour…',
  actionFailed: e => `Hmm, that didn't work: ${e}`,
  okTitle: v => `Session ${v} is ready. Time to update`,
  okBody: v => `We've checked Session ${v} and it works with Detour. Install it from here and you're covered: Session closes, updates, and comes back already on Tor. New releases often carry security fixes, so don't sit on this one for long. The download goes through Tor too, so give it a few minutes.`,
  okWarn: "One thing: don't use Session's own update button. It reopens the app without the patch, and you'd be connecting without Tor.",
  okManual: v => `Session ${v} checks out, but we can't install it automatically on this system. Grab it yourself, install it, then start Session with "detour launch" so the patch goes back on. New releases often carry security fixes, so don't sit on this one for long.`,
  install: 'Install it',
  openRelease: 'Open the download page',
  later: 'Remind me next time',
  whatChanged: 'See what changed (opens your browser)',
  downloading: p => `Downloading through Tor… ${p}%`,
  verifying: 'Checking that the installer is genuine…',
  closing: 'All good. Closing Session to install…',
  failed: e => `That didn't go through: ${e}`,
  badTitle: "Don't update Session yet, okay?",
  badBody: v => `Session ${v} is out, but we haven't checked it with Detour yet. We can't tell you whether it fixes anything important, so have a look at the release notes and judge for yourself.`,
  badWarn: 'If Session asks to download or install the update, pick "Later". Updating now wipes the patch, and Session would connect without Tor and show your real IP.',
  badNext: "Sit tight: once it's verified, you'll get the option to install it right here.",
  understood: "Got it, I'll wait",
  infoTitle: v => `Session ${v} is out. We're still checking it`,
  infoBody: (v, current) => `You're staying on ${current || 'your current version'} for now. We can't tell you whether ${v} fixes anything important, so have a look at the release notes and judge for yourself. Once it's verified, you can install it right here.`,
  infoNext: "Session's own updater is off while Detour is installed.",
  ok: 'Got it',
  toast: {
    updated: n => `Detour updated itself to ${n.to}.`,
    'update-rejected': n => `We blocked a Detour update (${n.version}): ${n.error || "its signature doesn't match"}. Nothing was changed, you're still on your current version.`,
    'update-failed': n => `Detour ${n.version} didn't install: ${n.error || 'unknown error'}. You're still on the previous version.`,
    'update-check-failing': n => `Heads up: Detour hasn't managed to check for updates in ${n.days} days (${n.error}). You could be missing security fixes, so it's worth a look.`,
    'session-updated': n => `Session is now on ${n.to}, with the Tor patch back in place.`,
    'session-update-failed': n => `Session ${n.version} didn't install: ${n.error}. You're still on the previous version.`,
    'list-unavailable': n => `Couldn't refresh the list of verified Session versions: ${n.error}. We're going with ${listCopy(n.savedAt)}, so newer versions might not show up yet.`,
  },
  lockedStale: (v, error, savedAt) => `Worth knowing: we couldn't refresh the list of verified versions (${error}). This call is based on ${listCopy(savedAt)}, so Session ${v} might already be verified. Quit, check that Tor is connected, and start Session again to retry.`,
  close: 'Dismiss',
};

function listCopy(savedAt) {
  const day = savedAt ? String(savedAt).slice(0, 10) : '';
  return /^\d{4}-\d{2}-\d{2}$/.test(day) ? `the copy saved on ${day}` : 'the copy that came with this version';
}

function whenDom(fn) {
  if (document.readyState === 'loading') window.addEventListener('DOMContentLoaded', fn, { once: true });
  else fn();
}

const BUTTON_CSS = 'display:block;width:100%;margin-top:10px;padding:12px 16px;border-radius:4px;cursor:pointer;font:inherit;font-size:15px;' +
  'transition:filter .15s ease, opacity .15s ease, background .15s ease;outline-offset:2px';

function overlay(id, { title, paragraphs, buttons, accent = TOR_PURPLE, onEscape = null }) {
  const old = document.getElementById(id);
  if (old) old.remove();
  const root = document.createElement('div');
  root.id = id;
  root.setAttribute('role', 'dialog');
  root.setAttribute('aria-modal', 'true');
  root.setAttribute('aria-labelledby', `${id}-title`);
  root.style.cssText = 'position:fixed;inset:0;z-index:2147483647;display:flex;align-items:center;justify-content:center;' +
    'background:rgba(0,0,0,.8);font-family:var(--font-default, sans-serif);opacity:0;transition:opacity .15s ease';
  const card = document.createElement('div');
  card.style.cssText = 'box-sizing:border-box;width:100%;max-width:480px;max-height:calc(100vh - 32px);overflow:auto;margin:16px;padding:24px 28px 28px;' +
    'border-radius:6px;background:var(--modal-background-content-color, #1b1b1b);color:var(--text-primary-color, #fff);' +
    `box-shadow:0 8px 40px rgba(0,0,0,.6);border:1px solid ${accent};line-height:1.5;font-size:15px`;
  const el = (tag, text, css) => { const e = document.createElement(tag); e.textContent = text; if (css) e.style.cssText = css; return e; };

  const brand = document.createElement('div');
  brand.style.cssText = `display:flex;align-items:center;gap:8px;margin-bottom:14px;font-size:12px;letter-spacing:.04em;color:${TOR_PURPLE}`;
  const icon = document.createElement('span');
  icon.style.cssText = 'display:flex;flex:none';
  icon.innerHTML = ONION_SVG;
  brand.append(icon, el('span', TEXT.brand, 'opacity:.9'));
  const heading = el('h2', title, `margin:0 0 12px;font-size:20px;line-height:1.3;color:${accent}`);
  heading.id = `${id}-title`;
  card.append(brand, heading);

  for (const p of paragraphs) {
    const text = typeof p === 'string' ? p : p.text;
    card.append(el('p', text, `margin:0 0 10px;${p.strong ? 'padding:10px 12px;border-radius:4px;background:rgba(255,77,77,.12);border-left:3px solid #ff4d4d' : ''}${p.caution ? 'padding:10px 12px;border-radius:4px;background:rgba(230,162,60,.12);border-left:3px solid #e6a23c;font-size:14px' : ''}${p.small ? ';font-size:13px;opacity:.75' : ''}`));
  }
  const status = el('p', '', 'margin:14px 0 0;font-size:13px;text-align:center;opacity:.85;min-height:1.5em');
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const track = el('div', '', 'height:4px;border-radius:2px;background:rgba(127,127,127,.25);margin-top:8px;overflow:hidden;display:none');
  const bar = el('div', '', `height:100%;border-radius:2px;background:${accent};width:0;transition:width .3s`);
  track.append(bar);

  const btns = buttons.map(({ label, primary, quiet, onClick }) => {
    const look = primary ? `background:${accent};color:#fff;border:1px solid ${accent};font-weight:600`
      : quiet ? 'background:transparent;color:inherit;border:1px solid transparent;opacity:.75;padding:8px 16px;font-size:14px;text-decoration:underline'
        : 'background:transparent;color:inherit;border:1px solid currentColor';
    const b = el('button', label, `${BUTTON_CSS};${look}`);
    b.type = 'button';
    const rest = quiet && !primary ? '.75' : '1';
    const hover = on => { if (!b.disabled) b.style.filter = on ? 'brightness(1.15)' : 'none'; };
    b.addEventListener('mouseenter', () => hover(true));
    b.addEventListener('mouseleave', () => hover(false));
    b.addEventListener('focus', () => { b.style.outline = `2px solid ${accent}`; });
    b.addEventListener('blur', () => { b.style.outline = 'none'; });
    b.addEventListener('click', () => { if (!b.disabled) onClick(api); });
    b.restOpacity = rest;
    return b;
  });
  card.append(...btns, status, track);
  root.append(card);

  root.addEventListener('keydown', e => {
    e.stopPropagation();
    if (e.key === 'Escape' && onEscape) { e.preventDefault(); onEscape(api); }
    if (e.key === 'Tab') {
      const live = btns.filter(b => !b.disabled);
      if (!live.length) return e.preventDefault();
      const i = live.indexOf(document.activeElement);
      e.preventDefault();
      live[(i + (e.shiftKey ? live.length - 1 : 1) + live.length) % live.length].focus();
    }
  }, true);

  document.body.append(root);
  requestAnimationFrame(() => {
    root.style.opacity = '1';
    const first = btns.find(b => !b.disabled);
    if (first) first.focus();
  });
  const api = {
    close: () => root.remove(),
    status: text => { status.textContent = text; },
    progress: pct => { track.style.display = 'block'; bar.style.width = `${pct}%`; },
    disable: on => btns.forEach(b => { b.disabled = on; b.style.filter = 'none'; b.style.opacity = on ? '.45' : b.restOpacity; b.style.cursor = on ? 'default' : 'pointer'; }),
  };
  return api;
}

const TOAST_COLOR = { ok: TOR_PURPLE, caution: '#e6a23c', warn: '#ff4d4d' };
const TOAST_LEVEL = { updated: 'ok', 'session-updated': 'ok', 'list-unavailable': 'caution' };

function pendingNotices() {
  const notices = [];
  try {
    const n = JSON.parse(process.env.SESSION_TOR_NOTICE || 'null');
    if (n) notices.push(n);
  } catch { }
  if (!isLocked()) {
    try {
      const s = JSON.parse(process.env.SESSION_TOR_SUPPORT || 'null');
      if (s && s.listError) notices.push({ kind: 'list-unavailable', error: s.listError, savedAt: s.listSavedAt });
    } catch { }
  }
  return notices.filter(n => TEXT.toast[n.kind]);
}

function showToasts() {
  if (typeof document === 'undefined') return;
  const notices = pendingNotices();
  if (!notices.length) return;
  const t = TEXT;
  const render = () => {
    const stack = document.createElement('div');
    stack.id = 'detour-toasts';
    stack.style.cssText = 'position:fixed;right:16px;bottom:64px;z-index:2147483646;display:flex;flex-direction:column;gap:10px;' +
      'align-items:flex-end;max-width:360px;font-family:var(--font-default, sans-serif)';
    for (const notice of notices) {
      const level = TOAST_LEVEL[notice.kind] || 'warn';
      const box = document.createElement('div');
      box.setAttribute('role', level === 'warn' ? 'alert' : 'status');
      box.style.cssText = 'box-sizing:border-box;width:100%;padding:14px 16px;border-radius:6px;' +
        'background:var(--modal-background-content-color, #1b1b1b);color:var(--text-primary-color, #fff);font-size:14px;line-height:1.4;' +
        `box-shadow:0 6px 24px rgba(0,0,0,.5);border-left:4px solid ${TOAST_COLOR[level]};display:flex;gap:12px;align-items:flex-start`;
      const text = document.createElement('span');
      text.style.flex = '1';
      text.textContent = t.toast[notice.kind](notice);
      const close = document.createElement('button');
      close.type = 'button';
      close.textContent = '×';
      close.title = t.close;
      close.setAttribute('aria-label', t.close);
      close.style.cssText = 'background:none;border:none;color:inherit;font-size:18px;cursor:pointer;line-height:1;padding:0';
      close.addEventListener('click', () => box.remove());
      box.append(text, close);
      stack.append(box);
      if (level === 'ok') setTimeout(() => box.remove(), 12000);
    }
    document.body.append(stack);
  };
  setTimeout(() => whenDom(render), 3000);
}

function bindInstallProgress(getActive) {
  const { ipcRenderer } = require('electron');
  const t = TEXT;
  ipcRenderer.on('detour:install-progress', (_e, p) => {
    const active = getActive();
    if (!active) return;
    if (p.stage === 'check') active.status(t.checkingCompat);
    if (p.stage === 'download') { active.status(t.downloading(p.pct)); active.progress(p.pct); }
    if (p.stage === 'verify') active.status(t.verifying);
    if (p.stage === 'closing') active.status(t.closing);
    if (p.stage === 'error') { active.status(t.failed(p.error)); active.disable(false); }
  });
}

function showUnsupportedNotice() {
  if (typeof document === 'undefined') return;
  let info = {};
  try { info = JSON.parse(process.env.SESSION_TOR_SUPPORT || '{}'); } catch { }
  const t = TEXT;
  const { ipcRenderer } = require('electron');
  const send = action => ipcRenderer.send('detour:action', action);
  let active = null;
  bindInstallProgress(() => active);
  const buttons = [];
  if (info.recommended) {
    buttons.push({
      label: t.installVersion(info.recommended),
      primary: true,
      onClick: o => {
        o.disable(true);
        o.status(t.checkingCompat);
        ipcRenderer.send('detour:install-session', 'compatible');
      },
    });
  }
  buttons.push(
    { label: t.download(info.recommended), primary: !info.recommended, onClick: () => send('download') },
    { label: t.quit, onClick: () => send('quit') },
    { label: t.uninstall, quiet: true, onClick: o => { o.disable(true); o.status(t.uninstalling); send('uninstall'); } },
  );
  ipcRenderer.on('detour:action-failed', (_e, f) => {
    if (!active) return;
    active.disable(false);
    active.status(t.actionFailed(f.error));
  });
  whenDom(() => {
    active = overlay('detour-notice', {
      title: t.lockedTitle,
      paragraphs: [
        t.lockedBody(info.version || '?'),
        ...(info.recommended ? [t.tested(info.recommended)] : []),
        ...(info.listError ? [{ text: t.lockedStale(info.version || '?', info.listError, info.listSavedAt), caution: true }] : []),
      ],
      buttons,
    });
  });
}

function watchSessionUpdates() {
  if (typeof document === 'undefined') return;
  const { ipcRenderer } = require('electron');
  const t = TEXT;
  let tool = {};
  try { tool = JSON.parse(process.env.SESSION_TOR_TOOL || '{}'); } catch { }
  const seenKey = v => `detour-seen-${v}`;
  let shownFor = null;
  let active = null;
  const show = info => {
    if (!info || !info.newer || shownFor === info.version) return;
    shownFor = info.version;
    const openRelease = () => ipcRenderer.send('detour:action', 'open-session-release');
    whenDom(() => {
      if (!info.supported) {
        if (tool.updaterOff) {
          try { if (localStorage.getItem(seenKey(info.version))) return; } catch { }
          const seen = o => { try { localStorage.setItem(seenKey(info.version), '1'); } catch { } o.close(); };
          active = overlay('detour-update', {
            title: t.infoTitle(info.version),
            paragraphs: [t.infoBody(info.version, info.current), { text: t.infoNext, small: true }],
            buttons: [{ label: t.ok, primary: true, onClick: seen }, { label: t.whatChanged, onClick: openRelease }],
            onEscape: seen,
          });
          return;
        }
        active = overlay('detour-update', {
          title: t.badTitle,
          accent: '#ff4d4d',
          paragraphs: [t.badBody(info.version), { text: t.badWarn, strong: true }, { text: t.badNext, small: true }],
          buttons: [{ label: t.understood, primary: true, onClick: o => o.close() }, { label: t.whatChanged, onClick: openRelease }],
        });
        return;
      }
      const canInstall = !!info.installer;
      let busy = false;
      active = overlay('detour-update', {
        title: t.okTitle(info.version),
        onEscape: o => { if (!busy) o.close(); },
        paragraphs: [
          canInstall ? t.okBody(info.version) : t.okManual(info.version),
          ...(tool.updaterOff ? [] : [{ text: t.okWarn, strong: true }]),
        ],
        buttons: [
          {
            label: canInstall ? t.install : t.openRelease,
            primary: true,
            onClick: o => {
              if (!canInstall) return openRelease();
              busy = true;
              o.disable(true);
              o.status(t.checkingCompat);
              ipcRenderer.send('detour:install-session', 'update');
            },
          },
          { label: t.later, onClick: o => o.close() },
        ],
      });
    });
  };
  ipcRenderer.on('detour:session-update', (_e, info) => show(info));
  bindInstallProgress(() => active);
  whenDom(() => ipcRenderer.invoke('detour:get-session-update').then(show).catch(() => {}));
}

const LATEST_YML = { win32: 'latest.yml', linux: 'latest-linux.yml', darwin: 'latest-mac.yml' };
const RELEASES = 'https://github.com/session-foundation/session-desktop/releases';
const SOURCE = 'https://raw.githubusercontent.com/session-foundation/session-desktop';

let installAgent = null;
function getInstallAgent() {
  if (!installAgent) {
    installAgent = new https.Agent();
    installAgent.detourInstall = true;
  }
  return installAgent;
}

function fetchBuffer(url, { maxBytes = 1024 * 1024, onProgress, redirects = 5, timeoutMs = 60000 } = {}) {
  return new Promise((resolve, reject) => {
    if (!url.startsWith('https://')) return reject(new Error('refusing non-https URL'));
    const req = https.get(url, { agent: getInstallAgent(), headers: { 'User-Agent': 'detour' } }, res => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        if (redirects <= 0) return reject(new Error('too many redirects'));
        return resolve(fetchBuffer(new URL(res.headers.location, url).toString(), { maxBytes, onProgress, redirects: redirects - 1, timeoutMs }));
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`HTTP ${res.statusCode}`)); }
      const total = Number(res.headers['content-length']) || 0;
      const chunks = [];
      let size = 0;
      res.on('data', d => {
        size += d.length;
        if (size > maxBytes) { req.destroy(); return reject(new Error('response too large')); }
        chunks.push(d);
        if (onProgress && total) onProgress(size, total);
      });
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

function parseLatestYml(text) {
  const top = key => { const m = text.match(new RegExp(`^${key}:\\s*['"]?([^'"\\r\\n]+)`, 'm')); return m ? m[1].trim() : null; };
  const files = [];
  const re = /^\s*-\s*url:\s*(\S+)\s*\r?\n\s*sha512:\s*(\S+)\s*\r?\n\s*size:\s*(\d+)/gm;
  let m;
  while ((m = re.exec(text))) files.push({ url: m[1], sha512: m[2], size: Number(m[3]) });
  return { version: top('version'), path: top('path'), sha512: top('sha512'), files };
}

function compareVersions(a, b) {
  const pa = String(a).split('.').map(n => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return Math.sign(d);
  }
  return 0;
}

function pickInstaller(yml, version, { platform = process.platform, arch = process.arch, packageType = null } = {}) {
  let file = null;
  let kind = null;
  if (platform === 'win32') {
    file = yml.files.find(f => f.url === yml.path && /\.exe$/i.test(f.url)) || yml.files.find(f => /\.exe$/i.test(f.url));
    kind = 'nsis';
  } else if (platform === 'darwin') {
    const want = arch === 'arm64' ? /-arm64-.*\.zip$/i : /-x64-.*\.zip$/i;
    file = yml.files.find(f => want.test(f.url));
    kind = 'mac-zip';
  } else if (platform === 'linux' && (packageType === 'deb' || packageType === 'rpm')) {
    file = yml.files.find(f => f.url.toLowerCase().endsWith(`.${packageType}`));
    kind = packageType;
  }
  if (!file) return null;
  return { url: `${RELEASES}/download/v${version}/${file.url}`, name: file.url, sha512: file.sha512, size: file.size, kind };
}

async function resolveInstaller(version, { platform = process.platform, arch = process.arch, packageType = null, fetch = fetchBuffer } = {}) {
  const yml = LATEST_YML[platform];
  if (!yml) return null;
  const text = (await fetch(`${RELEASES}/download/v${version}/${yml}`, { maxBytes: 256 * 1024 })).toString('utf8');
  return pickInstaller(parseLatestYml(text), version, { platform, arch, packageType });
}

function schemaSteps(source) {
  const m = String(source).match(/LOKI_SCHEMA_VERSIONS\b[^;]*?=\s*\[([\s\S]*?)\]\s*;/);
  if (!m) return null;
  const n = (m[1].match(/updateToSessionSchemaVersion\d+/g) || []).length;
  return n || null;
}

async function checkDowngrade({ installedSchema, target, fetch = fetchBuffer }) {
  if (!installedSchema) return { ok: false, reason: 'the database version of the installed Session could not be read' };
  let targetSchema = null;
  try {
    targetSchema = schemaSteps((await fetch(`${SOURCE}/v${target}/ts/node/migration/sessionMigrations.ts`, { maxBytes: 4 * 1024 * 1024 })).toString('utf8'));
  } catch (e) {
    return { ok: false, reason: `the database version of Session ${target} could not be checked (${e.message})` };
  }
  if (!targetSchema) return { ok: false, reason: `the database version of Session ${target} could not be read` };
  if (targetSchema < installedSchema) {
    return { ok: false, installedSchema, targetSchema, reason: `your messages database was already upgraded past what Session ${target} understands` };
  }
  return { ok: true, installedSchema, targetSchema };
}

function sessionUpdateFromYml(text, { current, list, platform = process.platform, arch = process.arch, packageType = null }) {
  const latest = parseLatestYml(text);
  if (!latest.version || compareVersions(latest.version, current) <= 0) return { newer: false, version: latest.version, current };
  return {
    newer: true,
    version: latest.version,
    current,
    supported: ((list && list.supported) || []).includes(latest.version),
    installer: pickInstaller(latest, latest.version, { platform, arch, packageType }),
  };
}

async function checkSessionUpdate({ current, platform = process.platform, arch = process.arch, packageType = null, supportedUrl, fallbackList, fetch = fetchBuffer }) {
  const yml = LATEST_YML[platform];
  if (!yml) return null;
  const text = (await fetch(`${RELEASES}/latest/download/${yml}`, { maxBytes: 256 * 1024 })).toString('utf8');
  let list = fallbackList || { supported: [] };
  if (supportedUrl && parseLatestYml(text).version && compareVersions(parseLatestYml(text).version, current) > 0) {
    try {
      const remote = JSON.parse((await fetch(supportedUrl, { maxBytes: 256 * 1024 })).toString('utf8'));
      if (remote && Array.isArray(remote.supported)) list = remote;
    } catch (_) { }
  }
  return sessionUpdateFromYml(text, { current, list, platform, arch, packageType });
}

async function downloadInstaller(installer, dir, onProgress, fetch = fetchBuffer) {
  const fs = require('fs');
  const path = require('path');
  const crypto = require('crypto');
  const data = await fetch(installer.url, { maxBytes: 600 * 1024 * 1024, onProgress, timeoutMs: 5 * 60 * 1000 });
  onProgress && onProgress(-1, -1);
  const sha512 = crypto.createHash('sha512').update(data).digest('base64');
  if (sha512 !== installer.sha512) throw new Error('installer checksum mismatch');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, path.basename(installer.name));
  fs.writeFileSync(file, data);
  return file;
}

module.exports = {
  install, socksConnect, proxyAddr, checkIsTor, buildConnectRequest, isLoopback, watchSocks, proxyAnswers, trackTor, pathDotColor,
  checkSessionUpdate, sessionUpdateFromYml, resolveInstaller, pickInstaller, checkDowngrade, schemaSteps, downloadInstaller,
  LATEST_YML, RELEASES,
  parseLatestYml, compareVersions, fetchBuffer,
};
