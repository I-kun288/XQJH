'use strict';
/*
 * 一句话长成一颗星球 —— 账号与云端保存服务
 *
 * 零依赖：只用 Node.js 自带模块（http / crypto / node:sqlite / fs / path），不需要 npm install。
 * 运行：  node server.js        然后打开 http://localhost:3000
 * 需要：  Node.js 22.13 或更高版本（内置 SQLite）
 *
 * 可选环境变量：
 *   PORT         监听端口，默认 3000（部署平台一般会自动设置）
 *   DATA_DIR     数据库所在目录，默认是项目下的 data/；部署时请指向持久化磁盘
 *   NODE_ENV     设为 production 时，登录 Cookie 会带上 Secure（只允许 HTTPS 传输）
 *   TRUST_PROXY  设为 1 时，信任反向代理传来的 X-Forwarded-Proto（部署在平台后面时用）
 *
 * 数据与权限：
 *   - 每颗星球都挂在所属用户名下，所有读写都带 user_id 条件，别的用户查不到也改不了。
 *   - 星球默认私密。“分享”会生成一个猜不到的链接，拿到链接的人只能只读查看；
 *     “公开”则会把星球放到探索页（/explore），任何人都能只读查看。两者都由主人随时撤回。
 *   - 密码只保存 scrypt 哈希，登录状态用 HttpOnly Cookie，数据库里只存会话令牌的哈希。
 *   - 数据库结构变化只通过“补列”的方式迁移，不会重建表或清空数据。
 */
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

let DatabaseSync;
try {
  ({ DatabaseSync } = require('node:sqlite'));
} catch (e) {
  console.error(`需要 Node.js 22.13 或更高版本（内置 node:sqlite）。当前版本：${process.version}`);
  process.exit(1);
}

/* ---------- 配置 ---------- */
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const IS_PROD = process.env.NODE_ENV === 'production';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const DB_FILE = path.join(DATA_DIR, 'planets.db');
const INDEX_FILE = path.join(__dirname, 'index.html');

const SESSION_COOKIE = 'sid';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_BODY = 96 * 1024;
const MAX_PLANETS = 20;
const PUBLIC_PER_PAGE = 12;
const MAX_THUMB = 40000;          // 预览图（data URL）的最大字符数
const LIMITS = { userMin: 3, userMax: 20, passMin: 8, passMax: 128, nameMax: 24, sentenceMax: 60, variantMax: 9999 };
const SCRYPT = { N: 16384, r: 8, p: 1 };
const USERNAME_RE = /^[\p{L}\p{N}_-]+$/u;
const SHARE_RE = /^[A-Za-z0-9_-]{16,64}$/;

/* ---------- 数据库 ---------- */
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(DB_FILE);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL,
    username_key  TEXT NOT NULL UNIQUE,
    nickname      TEXT,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE TABLE IF NOT EXISTS planets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    sentence    TEXT NOT NULL,
    variant     INTEGER NOT NULL DEFAULT 0,
    time        REAL NOT NULL,
    chaos       REAL NOT NULL,
    share_token TEXT UNIQUE,
    is_public   INTEGER NOT NULL DEFAULT 0,
    public_token TEXT,
    published_at INTEGER,
    thumb       TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_planets_user ON planets(user_id, updated_at DESC);
`);
// 安全迁移：只给已有的表补上新列，绝不重建表、不清空数据。已有的星球一律保持私密。
const planetColumns = new Set(db.prepare('PRAGMA table_info(planets)').all().map((c) => c.name));
if (!planetColumns.has('is_public')) db.exec('ALTER TABLE planets ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0');
if (!planetColumns.has('public_token')) db.exec('ALTER TABLE planets ADD COLUMN public_token TEXT');
if (!planetColumns.has('published_at')) db.exec('ALTER TABLE planets ADD COLUMN published_at INTEGER');
if (!planetColumns.has('thumb')) db.exec('ALTER TABLE planets ADD COLUMN thumb TEXT');
// 公开昵称：只有用户自己设置过才会展示；登录名永远不对外公开
const userColumns = new Set(db.prepare('PRAGMA table_info(users)').all().map((c) => c.name));
if (!userColumns.has('nickname')) db.exec('ALTER TABLE users ADD COLUMN nickname TEXT');
db.exec(`
  CREATE UNIQUE INDEX IF NOT EXISTS idx_planets_public_token ON planets(public_token) WHERE public_token IS NOT NULL;
  CREATE INDEX IF NOT EXISTS idx_planets_public ON planets(is_public, published_at DESC);
`);
const stmt = {
  userByKey: db.prepare('SELECT id, username, nickname, password_hash FROM users WHERE username_key = ?'),
  insertUser: db.prepare('INSERT INTO users (username, username_key, password_hash, created_at) VALUES (?, ?, ?, ?)'),
  updateNickname: db.prepare('UPDATE users SET nickname = ? WHERE id = ?'),
  insertSession: db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'),
  sessionUser: db.prepare(`SELECT u.id, u.username, u.nickname FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?`),
  deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
  purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
  listPlanets: db.prepare(`SELECT id, name, sentence, variant, time, chaos, share_token, is_public, public_token, (thumb IS NOT NULL) AS has_thumb, updated_at
    FROM planets WHERE user_id = ? ORDER BY updated_at DESC, id DESC`),
  planetById: db.prepare(`SELECT id, name, sentence, variant, time, chaos, share_token, is_public, public_token, (thumb IS NOT NULL) AS has_thumb, updated_at
    FROM planets WHERE id = ? AND user_id = ?`),
  countPlanets: db.prepare('SELECT COUNT(*) AS n FROM planets WHERE user_id = ?'),
  insertPlanet: db.prepare('INSERT INTO planets (user_id, name, sentence, variant, time, chaos, thumb, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'),
  updatePlanet: db.prepare('UPDATE planets SET name = ?, sentence = ?, variant = ?, time = ?, chaos = ?, thumb = COALESCE(?, thumb), updated_at = ? WHERE id = ? AND user_id = ?'),
  deletePlanet: db.prepare('DELETE FROM planets WHERE id = ? AND user_id = ?'),
  sharePlanet: db.prepare('UPDATE planets SET share_token = ? WHERE id = ? AND user_id = ?'),
  publicPlanet: db.prepare('UPDATE planets SET is_public = ?, public_token = ?, published_at = ? WHERE id = ? AND user_id = ?'),
  sharedPlanet: db.prepare(`SELECT p.name, p.sentence, p.variant, p.time, p.chaos, u.nickname AS owner
    FROM planets p JOIN users u ON u.id = p.user_id WHERE p.share_token = ?`),
  // 公开列表与详情：只读 is_public = 1 的星球，且只取展示需要的字段（创建者只给公开昵称，不给登录名）
  publicList: db.prepare(`SELECT p.public_token, p.name, p.sentence, p.variant, p.time, p.chaos, p.thumb, p.published_at, u.nickname AS owner
    FROM planets p JOIN users u ON u.id = p.user_id WHERE p.is_public = 1 ORDER BY p.published_at DESC, p.id DESC LIMIT ? OFFSET ?`),
  publicCount: db.prepare('SELECT COUNT(*) AS n FROM planets WHERE is_public = 1'),
  publicDetail: db.prepare(`SELECT p.public_token, p.name, p.sentence, p.variant, p.time, p.chaos, p.published_at, u.nickname AS owner
    FROM planets p JOIN users u ON u.id = p.user_id WHERE p.is_public = 1 AND p.public_token = ?`),
};

/* ---------- 小工具 ---------- */
const httpError = (status, message) => Object.assign(new Error(message), { status });
const now = () => Date.now();
const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');
const codePoints = (s) => Array.from(s);
const isSecure = (req) => IS_PROD || (TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https');

function securityHeaders() {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  };
}
function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, { ...securityHeaders(), 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0, tooLarge = false;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        // 超出上限：把已收到的内容丢掉，继续读完剩余部分，这样能正常回一个 413，而不是让对方看到“连接被断开”
        tooLarge = true; chunks.length = 0;
        if (size > MAX_BODY * 8) req.destroy();          // 大得离谱的请求，直接断开
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => (tooLarge ? reject(httpError(413, '提交的内容太长。')) : resolve(Buffer.concat(chunks))));
    req.on('error', reject);
  });
}
async function readJson(req) {
  if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) throw httpError(415, '请用 JSON 格式提交。');
  const buf = await readBody(req);
  let value;
  try { value = JSON.parse(buf.toString('utf8') || '{}'); } catch (e) { throw httpError(400, '提交的内容不是有效的 JSON。'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw httpError(400, '提交的内容格式不对。');
  return value;
}
function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function setSessionCookie(res, token, req) {
  const attrs = [`${SESSION_COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`];
  if (isSecure(req)) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}
function clearSessionCookie(res, req) {
  const attrs = [`${SESSION_COOKIE}=`, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (isSecure(req)) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}
const clientIp = (req) => (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';

/* ---------- 限流：防止有人暴力尝试密码或刷接口 ---------- */
const buckets = new Map();
function rateLimit(key, max, windowMs) {
  const t = now(), b = buckets.get(key);
  if (!b || b.reset <= t) { buckets.set(key, { count: 1, reset: t + windowMs }); return; }
  if (++b.count > max) throw httpError(429, '操作太频繁，请稍后再试。');
}
setInterval(() => {
  const t = now();
  for (const [k, b] of buckets) if (b.reset <= t) buckets.delete(k);
  stmt.purgeSessions.run(t);
}, 10 * 60 * 1000).unref();

/* ---------- 密码 ---------- */
let hashing = 0;
function scrypt(password, salt) {
  return new Promise((resolve, reject) => crypto.scrypt(password, salt, 64, SCRYPT, (err, key) => (err ? reject(err) : resolve(key))));
}
async function hashPassword(password) {
  if (hashing >= 6) throw httpError(503, '服务器正忙，请稍后再试。');
  hashing++;
  try {
    const salt = crypto.randomBytes(16);
    const key = await scrypt(password, salt);
    return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('hex')}$${key.toString('hex')}`;
  } finally { hashing--; }
}
async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const opts = { N: Number(parts[1]), r: Number(parts[2]), p: Number(parts[3]) };
  if (!(opts.N > 0 && opts.r > 0 && opts.p > 0)) return false;
  const expected = Buffer.from(parts[5], 'hex');
  if (hashing >= 6) throw httpError(503, '服务器正忙，请稍后再试。');
  hashing++;
  try {
    const key = await new Promise((resolve, reject) => crypto.scrypt(password, Buffer.from(parts[4], 'hex'), expected.length, opts, (err, k) => (err ? reject(err) : resolve(k))));
    return key.length === expected.length && crypto.timingSafeEqual(key, expected);
  } finally { hashing--; }
}

/* ---------- 输入校验 ---------- */
function cleanUsername(raw) {
  if (typeof raw !== 'string') throw httpError(400, '请填写用户名。');
  const name = raw.normalize('NFKC').trim(), n = codePoints(name).length;
  if (n < LIMITS.userMin || n > LIMITS.userMax) throw httpError(400, `用户名需要 ${LIMITS.userMin} 到 ${LIMITS.userMax} 个字符。`);
  if (!USERNAME_RE.test(name)) throw httpError(400, '用户名只能用字母、数字、中文、下划线和连字符。');
  return { display: name, key: name.toLowerCase() };
}
function cleanPassword(raw) {
  if (typeof raw !== 'string') throw httpError(400, '请填写密码。');
  const n = codePoints(raw).length;
  if (n < LIMITS.passMin || n > LIMITS.passMax) throw httpError(400, `密码需要 ${LIMITS.passMin} 到 ${LIMITS.passMax} 个字符。`);
  return raw;
}
function cleanSentence(raw) {
  if (typeof raw !== 'string') throw httpError(400, '句子不能为空。');
  const s = raw.replace(/[\u0000-\u001f\u007f-\u009f\u200b\u200e\u200f\u2028\u2029\ufeff]/g, ' ').replace(/\s+/g, ' ').trim();
  const g = typeof Intl.Segmenter === 'function' ? Array.from(new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(s), (x) => x.segment) : Array.from(s);
  if (!g.length) throw httpError(400, '先写一句话吧，哪怕只有两个字。');
  if (g.length > LIMITS.sentenceMax) throw httpError(400, `句子最多 ${LIMITS.sentenceMax} 个字符。`);
  return g.join('');
}
function cleanPlanet(body) {
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  if (!name || codePoints(name).length > LIMITS.nameMax) throw httpError(400, `星球名称需要 1 到 ${LIMITS.nameMax} 个字符。`);
  const variant = Number(body.variant);
  if (!Number.isInteger(variant) || variant < 0 || variant > LIMITS.variantMax) throw httpError(400, '星球版本号无效。');
  const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : null);
  const time = num(body.time), chaos = num(body.chaos);
  if (time === null || chaos === null) throw httpError(400, '星球参数无效。');
  // 预览图是可选的：只接受体积很小的 JPEG data URL，其他内容一律拒绝
  let thumb = null;
  if (body.thumb !== undefined && body.thumb !== null) {
    if (typeof body.thumb !== 'string' || body.thumb.length > MAX_THUMB || !/^data:image\/jpeg;base64,[A-Za-z0-9+/]+=*$/.test(body.thumb)) {
      throw httpError(400, '预览图格式不对或太大。');
    }
    thumb = body.thumb;
  }
  return { name, sentence: cleanSentence(body.sentence), variant, time, chaos, thumb };
}
const toPlanet = (row) => ({
  id: Number(row.id), name: row.name, sentence: row.sentence, variant: Number(row.variant), time: Number(row.time), chaos: Number(row.chaos),
  shared: !!row.share_token, shareToken: row.share_token || null,
  isPublic: !!row.is_public, publicToken: row.public_token || null, hasThumb: !!row.has_thumb,
  updatedAt: Number(row.updated_at),
});
/** 对外公开的数据：只有展示需要的字段，不含用户 ID、内部编号、分享令牌等 */
const toPublic = (row) => ({
  token: row.public_token, name: row.name, sentence: row.sentence, variant: Number(row.variant), time: Number(row.time), chaos: Number(row.chaos),
  owner: row.owner || null, thumb: row.thumb || null, publishedAt: Number(row.published_at),
});

/* ---------- 会话 ---------- */
function currentUser(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token || token.length > 200) return null;
  const row = stmt.sessionUser.get(sha256(token), now());
  return row ? { id: Number(row.id), username: row.username, nickname: row.nickname || null } : null;
}
function requireUser(req) {
  const user = currentUser(req);
  if (!user) throw httpError(401, '请先登录。');
  return user;
}
function startSession(res, req, userId) {
  const token = crypto.randomBytes(32).toString('base64url'), t = now();
  stmt.insertSession.run(sha256(token), userId, t + SESSION_TTL_MS, t);
  setSessionCookie(res, token, req);
}

/* ---------- 跨站请求防护：浏览器只会带同站 Cookie，这里再核对来源 ---------- */
function assertSameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'none') throw httpError(403, '拒绝来自其他网站的请求。');
  const origin = req.headers.origin;
  if (origin) {
    let host = '';
    try { host = new URL(origin).host; } catch (e) { host = ''; }
    if (host !== req.headers.host) throw httpError(403, '拒绝来自其他网站的请求。');
  }
}

/* ---------- 页面 ---------- */
function serveIndex(req, res) {
  let html;
  try { html = fs.readFileSync(INDEX_FILE); } catch (e) { return sendJson(res, 500, { error: '页面文件 index.html 缺失。' }); }
  // 页面里的脚本是内联的：把它的哈希写进 CSP，既允许它执行，又禁止任何其他内联脚本
  const m = /<script>([\s\S]*?)<\/script>/i.exec(html.toString('utf8'));
  const hash = crypto.createHash('sha256').update(m ? m[1] : '', 'utf8').digest('base64');
  res.writeHead(200, {
    ...securityHeaders(),
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-cache',
    'Content-Length': html.length,
    'Content-Security-Policy': `default-src 'self'; script-src 'self' 'sha256-${hash}'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
  });
  res.end(req.method === 'HEAD' ? undefined : html);
}

/* ---------- 接口 ---------- */
async function handleApi(req, res, url, pathname) {
  const method = req.method, parts = pathname.split('/').filter(Boolean);   // ['api', ...]
  if (method !== 'GET' && method !== 'HEAD') assertSameOrigin(req);
  const isGet = method === 'GET' || method === 'HEAD';

  if (parts[1] === 'me' && parts.length === 2 && isGet) return sendJson(res, 200, { user: currentUser(req) });

  // 公开昵称：显示在用户公开的星球上；留空则显示为匿名。登录名不会对外公开。
  if (parts[1] === 'me' && parts[2] === 'nickname' && parts.length === 3 && method === 'POST') {
    const user = requireUser(req);
    rateLimit('write:' + user.id, 120, 60 * 1000);
    const body = await readJson(req);
    let nickname = null;
    if (body.nickname !== null && body.nickname !== undefined && body.nickname !== '') {
      if (typeof body.nickname !== 'string') throw httpError(400, '昵称格式不对。');
      const n = body.nickname.replace(/[\u0000-\u001f\u007f-\u009f]/g, '').trim();
      if (codePoints(n).length > 20) throw httpError(400, '昵称最多 20 个字符。');
      nickname = n || null;
    }
    stmt.updateNickname.run(nickname, user.id);
    return sendJson(res, 200, { user: { id: user.id, username: user.username, nickname } });
  }

  if (parts[1] === 'register' && parts.length === 2 && method === 'POST') {
    rateLimit('reg:' + clientIp(req), 8, 10 * 60 * 1000);
    const body = await readJson(req);
    const name = cleanUsername(body.username), password = cleanPassword(body.password);
    if (stmt.userByKey.get(name.key)) throw httpError(409, '这个用户名已经被占用了，换一个试试。');
    const hash = await hashPassword(password);
    let id;
    try { id = Number(stmt.insertUser.run(name.display, name.key, hash, now()).lastInsertRowid); }
    catch (e) { throw httpError(409, '这个用户名已经被占用了，换一个试试。'); }
    startSession(res, req, id);
    return sendJson(res, 201, { user: { id, username: name.display, nickname: null } });
  }

  if (parts[1] === 'login' && parts.length === 2 && method === 'POST') {
    const ip = clientIp(req);
    rateLimit('login:' + ip, 20, 10 * 60 * 1000);
    const body = await readJson(req);
    const key = (typeof body.username === 'string' ? body.username.normalize('NFKC').trim() : '').toLowerCase();
    rateLimit('login-user:' + key, 10, 10 * 60 * 1000);
    const password = typeof body.password === 'string' ? body.password : '';
    const row = key ? stmt.userByKey.get(key) : undefined;
    if (!row) { await hashPassword(password || 'x'); throw httpError(401, '用户名或密码不正确。'); }   // 找不到用户时也做一次哈希，避免通过响应时间猜出用户名
    if (!(await verifyPassword(password, row.password_hash))) throw httpError(401, '用户名或密码不正确。');
    startSession(res, req, Number(row.id));
    return sendJson(res, 200, { user: { id: Number(row.id), username: row.username, nickname: row.nickname || null } });
  }

  if (parts[1] === 'logout' && parts.length === 2 && method === 'POST') {
    await readJson(req);
    const token = parseCookies(req)[SESSION_COOKIE];
    if (token) stmt.deleteSession.run(sha256(token));
    clearSessionCookie(res, req);
    return sendJson(res, 200, { ok: true });
  }

  if (parts[1] === 'planets') {
    if (parts.length === 2 && isGet) {
      const user = requireUser(req);
      return sendJson(res, 200, { planets: stmt.listPlanets.all(user.id).map(toPlanet), max: MAX_PLANETS });
    }
    if (parts.length === 2 && method === 'POST') {
      const user = requireUser(req);
      rateLimit('write:' + user.id, 120, 60 * 1000);
      const data = cleanPlanet(await readJson(req));
      if (Number(stmt.countPlanets.get(user.id).n) >= MAX_PLANETS) throw httpError(400, `每个账号最多保存 ${MAX_PLANETS} 颗星球，请先删除几颗。`);
      const t = now();
      const id = Number(stmt.insertPlanet.run(user.id, data.name, data.sentence, data.variant, data.time, data.chaos, data.thumb, t, t).lastInsertRowid);
      return sendJson(res, 201, { planet: toPlanet({ id, ...data, share_token: null, is_public: 0, public_token: null, has_thumb: !!data.thumb, updated_at: t }) });
    }
    if (parts.length === 3 && /^\d{1,12}$/.test(parts[2])) {
      const user = requireUser(req), id = Number(parts[2]);
      if (method === 'PUT') {
        rateLimit('write:' + user.id, 120, 60 * 1000);
        const data = cleanPlanet(await readJson(req));
        if (stmt.updatePlanet.run(data.name, data.sentence, data.variant, data.time, data.chaos, data.thumb, now(), id, user.id).changes === 0) throw httpError(404, '没有这颗星球，或者它不属于你。');
        return sendJson(res, 200, { planet: toPlanet(stmt.planetById.get(id, user.id)) });
      }
      if (method === 'DELETE') {
        rateLimit('write:' + user.id, 120, 60 * 1000);
        if (stmt.deletePlanet.run(id, user.id).changes === 0) throw httpError(404, '没有这颗星球，或者它不属于你。');
        return sendJson(res, 200, { ok: true });
      }
    }
    if (parts.length === 4 && parts[3] === 'share' && /^\d{1,12}$/.test(parts[2]) && method === 'POST') {
      const user = requireUser(req), id = Number(parts[2]);
      rateLimit('write:' + user.id, 120, 60 * 1000);
      const body = await readJson(req);
      if (typeof body.shared !== 'boolean') throw httpError(400, '请说明是开启还是关闭分享。');
      // 每次开启都换一个全新的链接：取消分享后，旧的链接就作废了
      const token = body.shared ? crypto.randomBytes(16).toString('base64url') : null;
      if (stmt.sharePlanet.run(token, id, user.id).changes === 0) throw httpError(404, '没有这颗星球，或者它不属于你。');
      return sendJson(res, 200, { planet: toPlanet(stmt.planetById.get(id, user.id)) });
    }
    if (parts.length === 4 && parts[3] === 'public' && /^\d{1,12}$/.test(parts[2]) && method === 'POST') {
      const user = requireUser(req), id = Number(parts[2]);
      rateLimit('write:' + user.id, 120, 60 * 1000);
      const body = await readJson(req);
      if (typeof body.public !== 'boolean') throw httpError(400, '请说明是公开还是设为私密。');
      // 公开时生成一个猜不到的地址；设为私密时立刻清掉它，公开主页和公开接口都查不到这颗星球
      const token = body.public ? crypto.randomBytes(16).toString('base64url') : null;
      if (stmt.publicPlanet.run(body.public ? 1 : 0, token, body.public ? now() : null, id, user.id).changes === 0) throw httpError(404, '没有这颗星球，或者它不属于你。');
      return sendJson(res, 200, { planet: toPlanet(stmt.planetById.get(id, user.id)) });
    }
  }

  // 公开主页：不需要登录，只返回主人主动公开的星球
  if (parts[1] === 'public' && parts[2] === 'planets') {
    rateLimit('pub:' + clientIp(req), 120, 60 * 1000);
    if (parts.length === 3 && isGet) {
      const page = Math.min(10000, Math.max(1, Math.floor(Number(url.searchParams.get('page')) || 1)));
      const total = Number(stmt.publicCount.get().n);
      const rows = stmt.publicList.all(PUBLIC_PER_PAGE, (page - 1) * PUBLIC_PER_PAGE);
      return sendJson(res, 200, { planets: rows.map(toPublic), page, per: PUBLIC_PER_PAGE, total, hasMore: page * PUBLIC_PER_PAGE < total });
    }
    if (parts.length === 4 && isGet && SHARE_RE.test(parts[3])) {
      const row = stmt.publicDetail.get(parts[3]);
      if (!row) throw httpError(404, '这颗星球没有公开，或者已经设为私密。');
      return sendJson(res, 200, { planet: toPublic(row) });
    }
  }

  if (parts[1] === 'shared' && parts.length === 3 && isGet && SHARE_RE.test(parts[2])) {
    const row = stmt.sharedPlanet.get(parts[2]);
    if (!row) throw httpError(404, '这个分享链接无效，或者已经取消分享。');
    return sendJson(res, 200, { planet: { name: row.name, sentence: row.sentence, variant: Number(row.variant), time: Number(row.time), chaos: Number(row.chaos), owner: row.owner || null } });
  }

  return sendJson(res, 404, { error: '没有这个接口。' });
}

async function handle(req, res) {
  let pathname;
  try { pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname); }
  catch (e) { return sendJson(res, 400, { error: '请求地址无效。' }); }
  if (pathname.startsWith('/api/')) return handleApi(req, res, new URL(req.url, 'http://localhost'), pathname);
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: '不支持的请求方式。' });
  // 只对外提供这一个页面（主页、探索页、分享页、公开页都是它）；其余文件（源码、数据库、配置）一律不暴露
  if (pathname === '/' || pathname === '/index.html' || pathname === '/explore' || /^\/(s|p)\/[A-Za-z0-9_-]{16,64}\/?$/.test(pathname)) return serveIndex(req, res);
  if (pathname === '/favicon.ico') { res.writeHead(204, securityHeaders()); return res.end(); }
  return sendJson(res, 404, { error: '没有这个页面。' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    const status = err.status || 500;
    if (status >= 500) console.error('[error]', req.method, req.url, err);
    if (!res.headersSent) sendJson(res, status, { error: status >= 500 ? '服务器出了点问题，请稍后再试。' : err.message });
    else res.end();
  });
});
server.requestTimeout = 20000;        // 整个请求最多 20 秒
server.headersTimeout = 10000;
server.keepAliveTimeout = 5000;
server.listen(PORT, HOST, () => {
  console.log(`一句话长成一颗星球：服务已启动  http://localhost:${PORT}`);
  console.log(`数据库：${DB_FILE}`);
});
function shutdown() {
  server.close(() => { try { db.close(); } catch (e) { /* 忽略 */ } process.exit(0); });
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
