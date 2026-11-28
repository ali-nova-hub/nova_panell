'use strict';
/**
 * Nova Panel
 * - پنل مدیریت + ساب‌لینک + اینباند VLESS over WebSocket روی یک پورت (PORT)
 * - بدون نیاز به Xray؛ همه‌چیز داخل همین پروسه است.
 */
const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = +process.env.PORT || 8080;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PUB = path.join(__dirname, 'public');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_FILE = path.join(DATA_DIR, 'db.json');

const rnd = (n) => crypto.randomBytes(n).toString('hex');
const hashPass = (p, salt) => crypto.scryptSync(String(p), salt, 32).toString('hex');

/* ───────────────────────── دیتابیس ───────────────────────── */
let db;
let dirty = false;

function addUser(name, limitGB, expireTs) {
  const u = {
    id: rnd(6),
    name: String(name || 'user').slice(0, 40),
    uuid: crypto.randomUUID(),
    token: rnd(12),
    limit: Math.max(0, Math.round((+limitGB || 0) * 1073741824)),
    used: 0,
    expire: expireTs || 0,
    enabled: true,
    created: Date.now(),
  };
  db.users.push(u);
  return u;
}

function load() {
  try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { db = null; }
  if (!db) {
    const salt = rnd(8);
    const envPass = process.env.ADMIN_PASS;
    db = {
      secret: rnd(32),
      admin: {
        user: process.env.ADMIN_USER || 'admin',
        salt,
        hash: hashPass(envPass || 'admin', salt),
        isDefault: !envPass,
      },
      settings: { address: '', host: '', port: 443, wsPath: '/' + rnd(4), remark: 'Nova' },
      users: [],
    };
    addUser('کاربر اولیه', 0, 0);
    save(true);
  }
}
function save(now) {
  dirty = true;
  if (now) flush();
}
function flush() {
  if (!dirty) return;
  dirty = false;
  try {
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DB_FILE);
  } catch (e) { console.error('save error', e.message); }
}
setInterval(flush, 8000);
process.on('SIGTERM', () => { flush(); process.exit(0); });
process.on('SIGINT', () => { flush(); process.exit(0); });
load();

/* ───────────────────────── احراز هویت ───────────────────────── */
function sign(o) {
  const p = Buffer.from(JSON.stringify(o)).toString('base64url');
  return p + '.' + crypto.createHmac('sha256', db.secret).update(p).digest('base64url');
}
function verify(t) {
  if (!t) return null;
  const [p, s] = t.split('.');
  if (!p || !s) return null;
  const e = crypto.createHmac('sha256', db.secret).update(p).digest('base64url');
  if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
  try {
    const o = JSON.parse(Buffer.from(p, 'base64url').toString());
    return o.exp > Date.now() ? o : null;
  } catch { return null; }
}
function cookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((c) => {
    const i = c.indexOf('=');
    if (i > 0) out[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim());
  });
  return out;
}
const authed = (req) => !!verify(cookies(req).nova);

const attempts = new Map();
function tooMany(ip) {
  const now = Date.now();
  const a = (attempts.get(ip) || []).filter((t) => now - t < 600000);
  attempts.set(ip, a);
  return a.length >= 10;
}

/* ───────────────────────── ابزارها ───────────────────────── */
function getHost(req) {
  return (
    db.settings.host ||
    process.env.RAILWAY_PUBLIC_DOMAIN ||
    String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].split(':')[0]
  );
}
function proto(req) {
  return String(req.headers['x-forwarded-proto'] || 'http').split(',')[0];
}
function buildLink(u, req) {
  const s = db.settings;
  const host = getHost(req);
  const addr = s.address || host;
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: host,
    fp: 'chrome',
    type: 'ws',
    host,
    path: s.wsPath,
  });
  return `vless://${u.uuid}@${addr}:${s.port}?${q.toString()}#${encodeURIComponent(s.remark + '-' + u.name)}`;
}
const isOk = (u) =>
  u.enabled && (!u.limit || u.used < u.limit) && (!u.expire || u.expire > Date.now());

const online = new Map(); // userId -> count

function pubUser(u, req) {
  return {
    id: u.id, name: u.name, uuid: u.uuid, token: u.token, limit: u.limit, used: u.used,
    expire: u.expire, enabled: u.enabled, created: u.created, ok: isOk(u),
    online: online.get(u.id) || 0,
    link: buildLink(u, req),
    subUrl: `${proto(req)}://${req.headers['x-forwarded-host'] || req.headers.host}/sub/${u.token}`,
  };
}

function readBody(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', (c) => { b += c; if (b.length > 100000) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch { resolve({}); } });
    req.on('error', () => resolve({}));
  });
}
function json(res, code, obj, headers) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...(headers || {}) });
  res.end(JSON.stringify(obj));
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json',
};
function serveStatic(req, res, file) {
  const fp = path.normalize(path.join(PUB, file));
  if (!fp.startsWith(PUB)) { res.writeHead(403); return res.end(); }
  fs.readFile(fp, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'application/octet-stream' });
    res.end(data);
  });
}

/* ───────────────────────── HTTP ───────────────────────── */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

  try {
    /* ساب‌لینک عمومی */
    let m = p.match(/^\/sub\/([a-f0-9]+)$/);
    if (m) {
      const u = db.users.find((x) => x.token === m[1]);
      if (!u) { res.writeHead(404); return res.end('Not found'); }
      const wantsHtml = String(req.headers.accept || '').includes('text/html') && !url.searchParams.has('raw');
      if (wantsHtml) return serveStatic(req, res, 'sub.html');
      const body = isOk(u) ? Buffer.from(buildLink(u, req)).toString('base64') : '';
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Subscription-Userinfo': `upload=0; download=${u.used}; total=${u.limit}; expire=${u.expire ? Math.floor(u.expire / 1000) : 0}`,
        'Profile-Title': 'base64:' + Buffer.from(db.settings.remark + ' - ' + u.name).toString('base64'),
        'Profile-Update-Interval': '12',
        'Cache-Control': 'no-store',
      });
      return res.end(body);
    }
    m = p.match(/^\/api\/sub\/([a-f0-9]+)$/);
    if (m) {
      const u = db.users.find((x) => x.token === m[1]);
      if (!u) return json(res, 404, { error: 'not found' });
      return json(res, 200, {
        name: u.name, used: u.used, limit: u.limit, expire: u.expire, ok: isOk(u),
        remark: db.settings.remark, link: buildLink(u, req),
        subUrl: `${proto(req)}://${req.headers['x-forwarded-host'] || req.headers.host}/sub/${u.token}`,
      });
    }

    /* ورود */
    if (p === '/api/login' && req.method === 'POST') {
      if (tooMany(ip)) return json(res, 429, { error: 'تعداد تلاش بیش از حد؛ ۱۰ دقیقه صبر کن' });
      const b = await readBody(req);
      const a = db.admin;
      const okU = String(b.user || '') === a.user;
      const h = hashPass(b.pass || '', a.salt);
      const okP = h.length === a.hash.length && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(a.hash));
      if (!okU || !okP) {
        attempts.get(ip).push(Date.now());
        return json(res, 401, { error: 'نام کاربری یا رمز عبور اشتباه است' });
      }
      const secure = proto(req) === 'https' ? '; Secure' : '';
      return json(res, 200, { ok: true }, {
        'Set-Cookie': `nova=${sign({ u: a.user, exp: Date.now() + 7 * 86400000 })}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${secure}`,
      });
    }
    if (p === '/api/logout') {
      return json(res, 200, { ok: true }, { 'Set-Cookie': 'nova=; HttpOnly; Path=/; Max-Age=0' });
    }

    /* API محافظت‌شده */
    if (p.startsWith('/api/')) {
      if (!authed(req)) return json(res, 401, { error: 'unauthorized' });

      if (p === '/api/state' && req.method === 'GET') {
        const total = db.users.reduce((s, u) => s + u.used, 0);
        let on = 0; online.forEach((v) => (on += v));
        return json(res, 200, {
          admin: { user: db.admin.user, isDefault: !!db.admin.isDefault },
          settings: { ...db.settings, effectiveHost: getHost(req) },
          stats: {
            users: db.users.length,
            active: db.users.filter(isOk).length,
            total, online: on,
            uptime: Math.floor(process.uptime()),
          },
          users: db.users.map((u) => pubUser(u, req)),
        });
      }

      if (p === '/api/users' && req.method === 'POST') {
        const b = await readBody(req);
        if (!String(b.name || '').trim()) return json(res, 400, { error: 'نام را وارد کن' });
        const exp = b.expire ? new Date(b.expire).getTime() || 0 : 0;
        const u = addUser(String(b.name).trim(), b.limitGB, exp);
        save();
        return json(res, 200, pubUser(u, req));
      }

      m = p.match(/^\/api\/users\/([a-f0-9]+)(\/reset|\/regen)?$/);
      if (m) {
        const u = db.users.find((x) => x.id === m[1]);
        if (!u) return json(res, 404, { error: 'not found' });
        if (m[2] === '/reset' && req.method === 'POST') { u.used = 0; save(); return json(res, 200, { ok: true }); }
        if (m[2] === '/regen' && req.method === 'POST') {
          u.uuid = crypto.randomUUID(); u.token = rnd(12); save();
          return json(res, 200, { ok: true });
        }
        if (req.method === 'PUT') {
          const b = await readBody(req);
          if (b.name !== undefined) u.name = String(b.name).trim().slice(0, 40) || u.name;
          if (b.limitGB !== undefined) u.limit = Math.max(0, Math.round((+b.limitGB || 0) * 1073741824));
          if (b.expire !== undefined) u.expire = b.expire ? new Date(b.expire).getTime() || 0 : 0;
          if (b.enabled !== undefined) u.enabled = !!b.enabled;
          save();
          return json(res, 200, pubUser(u, req));
        }
        if (req.method === 'DELETE') {
          db.users = db.users.filter((x) => x.id !== u.id);
          save();
          return json(res, 200, { ok: true });
        }
      }

      if (p === '/api/settings' && req.method === 'PUT') {
        const b = await readBody(req);
        const s = db.settings;
        if (b.address !== undefined) s.address = String(b.address).trim().slice(0, 200);
        if (b.host !== undefined) s.host = String(b.host).trim().slice(0, 200);
        if (b.port !== undefined) s.port = Math.min(65535, Math.max(1, +b.port || 443));
        if (b.remark !== undefined) s.remark = String(b.remark).trim().slice(0, 30) || 'Nova';
        if (b.wsPath !== undefined) {
          let w = String(b.wsPath).trim();
          if (!w.startsWith('/')) w = '/' + w;
          if (w === '/' || w.startsWith('/api') || w.startsWith('/sub')) return json(res, 400, { error: 'مسیر WS نامعتبر است' });
          s.wsPath = w.slice(0, 60);
        }
        save();
        return json(res, 200, { ok: true });
      }

      if (p === '/api/password' && req.method === 'POST') {
        const b = await readBody(req);
        const nu = String(b.user || '').trim();
        const np = String(b.pass || '');
        if (nu.length < 3 || np.length < 6) return json(res, 400, { error: 'یوزرنیم حداقل ۳ و رمز حداقل ۶ کاراکتر' });
        db.admin.user = nu;
        db.admin.salt = rnd(8);
        db.admin.hash = hashPass(np, db.admin.salt);
        db.admin.isDefault = false;
        db.secret = rnd(32); // همه نشست‌ها باطل می‌شوند
        save(true);
        return json(res, 200, { ok: true }, { 'Set-Cookie': 'nova=; HttpOnly; Path=/; Max-Age=0' });
      }
      return json(res, 404, { error: 'not found' });
    }

    /* صفحات */
    if (p === '/' || p === '/index.html') return serveStatic(req, res, 'index.html');
    if (p === '/healthz') { res.writeHead(200); return res.end('ok'); }
    return serveStatic(req, res, p.replace(/^\/+/, ''));
  } catch (e) {
    console.error(e);
    if (!res.headersSent) json(res, 500, { error: 'server error' });
  }
});

/* ───────────────────────── اینباند VLESS over WS ───────────────────────── */
const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false });

server.on('upgrade', (req, socket, head) => {
  const p = new URL(req.url, 'http://x').pathname;
  if (p !== db.settings.wsPath) { socket.destroy(); return; }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

function parseVless(buf) {
  if (buf.length < 24) return null;
  const ver = buf[0];
  const raw = buf.subarray(1, 17).toString('hex');
  const uuid = `${raw.slice(0, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}-${raw.slice(16, 20)}-${raw.slice(20)}`;
  let o = 18 + buf[17];
  const cmd = buf[o++];
  const port = buf.readUInt16BE(o); o += 2;
  const at = buf[o++];
  let addr;
  if (at === 1) { addr = Array.from(buf.subarray(o, o + 4)).join('.'); o += 4; }
  else if (at === 2) { const l = buf[o++]; addr = buf.subarray(o, o + l).toString(); o += l; }
  else if (at === 3) {
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(o + i * 2).toString(16));
    addr = parts.join(':'); o += 16;
  } else return null;
  return { ver, uuid, cmd, port, addr, payload: buf.subarray(o) };
}

wss.on('connection', (ws) => {
  let remote = null;
  let user = null;
  let ready = false;
  let alive = true;

  const hb = setInterval(() => {
    if (!alive) return ws.terminate();
    alive = false;
    try { ws.ping(); } catch {}
  }, 25000);
  ws.on('pong', () => { alive = true; });

  const cleanup = () => {
    clearInterval(hb);
    if (user) {
      const c = (online.get(user.id) || 1) - 1;
      if (c <= 0) online.delete(user.id); else online.set(user.id, c);
      user = null;
    }
    if (remote) { remote.destroy(); remote = null; }
  };
  ws.on('close', cleanup);
  ws.on('error', cleanup);

  ws.on('message', (data) => {
    alive = true;
    const buf = Buffer.isBuffer(data) ? data : Buffer.concat(Array.isArray(data) ? data : [Buffer.from(data)]);
    if (ready) {
      if (user) user.used += buf.length;
      if (remote) remote.write(buf);
      return;
    }
    let h;
    try { h = parseVless(buf); } catch { h = null; }
    if (!h || h.cmd !== 1) return ws.close();
    const u = db.users.find((x) => x.uuid === h.uuid);
    if (!u || !isOk(u)) return ws.close();
    user = u;
    online.set(u.id, (online.get(u.id) || 0) + 1);
    ready = true;
    u.used += buf.length;

    let first = true;
    remote = net.connect({ host: h.addr, port: h.port }, () => {
      if (h.payload.length) remote.write(h.payload);
    });
    remote.setNoDelay(true);
    remote.on('data', (chunk) => {
      if (ws.readyState !== 1) return;
      if (user) {
        user.used += chunk.length;
        if (user.limit && user.used >= user.limit) { ws.close(); return; }
      }
      if (first) { first = false; ws.send(Buffer.concat([Buffer.from([h.ver, 0]), chunk])); }
      else ws.send(chunk);
      if (ws.bufferedAmount > 4 * 1024 * 1024) {
        remote.pause();
        const t = setInterval(() => {
          if (ws.bufferedAmount < 1024 * 1024 || ws.readyState !== 1) { clearInterval(t); if (remote) remote.resume(); }
        }, 50);
      }
    });
    remote.on('error', () => { try { ws.close(); } catch {} });
    remote.on('close', () => { try { ws.close(); } catch {} });
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Nova Panel listening on :${PORT}`);
  console.log(`WS path: ${db.settings.wsPath}`);
  if (db.admin.isDefault) console.log('Default login → admin / admin  (حتماً عوضش کن!)');
});
