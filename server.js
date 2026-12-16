/**
 * 沪上物理贾老师 · 初中光学期末练习网站（零依赖 Node.js 自托管服务）
 *
 * 使用方法：
 *   ADMIN_PASSWORD=你的教师密码 PORT=3000 node server.js
 *
 * 无需安装任何 npm 包，数据自动持久化到同目录下的 codes-db.json。
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || 'jia2026').trim();
const PUBLIC_DIR = path.join(__dirname, 'public');
const DB_FILE = path.join(__dirname, 'codes-db.json');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
};

function loadDb() {
  if (!fs.existsSync(DB_FILE)) {
    return { codes: {} };
  }
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf-8'));
  } catch {
    return { codes: {} };
  }
}

function saveDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf-8');
}

function normalizeCode(raw) {
  return String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
}

function randomSeg(len = 4) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const buf = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += chars[buf[i] % chars.length];
  return out;
}

function signToken() {
  const payload = `admin:${Date.now()}`;
  const sig = crypto.createHmac('sha256', ADMIN_PASSWORD).update(payload).digest('hex');
  return `${payload}:${sig}`;
}

function verifyToken(token) {
  if (!token) return false;
  const parts = token.split(':');
  if (parts.length !== 3 || parts[0] !== 'admin') return false;
  const ts = Number(parts[1]);
  if (!Number.isFinite(ts) || Date.now() - ts > 12 * 60 * 60 * 1000) return false;
  const payload = `${parts[0]}:${parts[1]}`;
  const expected = crypto.createHmac('sha256', ADMIN_PASSWORD).update(payload).digest('hex');
  return expected === parts[2];
}

function sendJson(res, data, status = 200) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) reject(new Error('Body too large'));
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || '/').split('?')[0];

  if (urlPath === '/api/verify' && req.method === 'GET') {
    return sendJson(res, { ok: true, mode: 'node', kvReady: true });
  }

  if (urlPath === '/api/verify' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const code = normalizeCode(body.code);
      const deviceId = String(body.deviceId || '').trim();
      const deviceInfo = String(body.deviceInfo || '未知设备').slice(0, 120);
      const studentName = String(body.studentName || '').trim().slice(0, 40);
      if (!code || !deviceId) return sendJson(res, { ok: false, error: '请输入有效的专属学习密码' }, 400);

      const db = loadDb();
      const record = db.codes[code];
      if (!record) return sendJson(res, { ok: false, error: '密码不存在，请核对或联系贾老师获取' }, 404);
      if (record.status === 'revoked') return sendJson(res, { ok: false, error: '该密码已被老师停用' }, 403);

      const now = new Date().toISOString();
      if (!record.boundDeviceId) {
        record.boundDeviceId = deviceId;
        record.boundDeviceInfo = deviceInfo;
        record.boundAt = now;
        record.lastLoginAt = now;
        record.status = 'bound';
        if (studentName && !record.studentName) record.studentName = studentName;
        saveDb(db);
        return sendJson(res, { ok: true, code: record.code, studentName: record.studentName || record.note || '', boundAt: record.boundAt, firstBind: true });
      }
      if (record.boundDeviceId === deviceId) {
        record.lastLoginAt = now;
        if (studentName && !record.studentName) record.studentName = studentName;
        saveDb(db);
        return sendJson(res, { ok: true, code: record.code, studentName: record.studentName || record.note || '', boundAt: record.boundAt, firstBind: false });
      }
      return sendJson(res, { ok: false, error: '该密码已被其他设备绑定使用（每个密码仅限一人使用）。如需更换设备，请联系贾老师重置。', codeLocked: true }, 403);
    } catch {
      return sendJson(res, { ok: false, error: '请求格式错误' }, 400);
    }
  }

  if (urlPath === '/api/admin' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      const action = body.action;
      if (action === 'login') {
        if (String(body.password || '').trim() !== ADMIN_PASSWORD) {
          return sendJson(res, { ok: false, error: '管理员密码错误' }, 401);
        }
        return sendJson(res, { ok: true, token: signToken() });
      }
      const auth = req.headers.authorization || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
      if (!verifyToken(token)) return sendJson(res, { ok: false, error: '管理员登录已过期，请重新登录' }, 401);

      const db = loadDb();
      if (action === 'list') {
        const list = Object.values(db.codes).sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
        return sendJson(res, { ok: true, codes: list });
      }
      if (action === 'generate') {
        const count = Math.min(Math.max(parseInt(body.count, 10) || 1, 1), 100);
        const prefix = normalizeCode(body.prefix || 'JIA') || 'JIA';
        const noteLines = String(body.notes || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        const created = [];
        const now = new Date().toISOString();
        for (let i = 0; i < count; i++) {
          let code = '';
          for (let t = 0; t < 20; t++) {
            const cand = `${prefix}-${randomSeg(4)}-${randomSeg(4)}`;
            if (!db.codes[cand]) { code = cand; break; }
          }
          if (!code) continue;
          const record = {
            code,
            note: noteLines.length > 0 ? (noteLines[i] || noteLines[0]) : '',
            studentName: '',
            status: 'unused',
            boundDeviceId: null,
            boundDeviceInfo: '',
            createdAt: now,
            boundAt: null,
            lastLoginAt: null,
          };
          db.codes[code] = record;
          created.push(record);
        }
        saveDb(db);
        return sendJson(res, { ok: true, created });
      }
      const code = normalizeCode(body.code);
      if (action === 'delete') {
        delete db.codes[code];
        saveDb(db);
        return sendJson(res, { ok: true });
      }
      const record = db.codes[code];
      if (!record) return sendJson(res, { ok: false, error: '未找到该密码' }, 404);
      if (action === 'reset') {
        record.boundDeviceId = null;
        record.boundDeviceInfo = '';
        record.boundAt = null;
        record.status = 'unused';
      } else if (action === 'revoke') {
        record.status = 'revoked';
      } else if (action === 'enable') {
        record.status = record.boundDeviceId ? 'bound' : 'unused';
      }
      saveDb(db);
      return sendJson(res, { ok: true, record });
    } catch {
      return sendJson(res, { ok: false, error: '请求格式错误' }, 400);
    }
  }

  // Static files
  let relPath = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  relPath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, relPath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Not Found');
  }
  const ext = path.extname(fullPath).toLowerCase();
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
  fs.createReadStream(fullPath).pipe(res);
});

server.listen(PORT, () => {
  console.log(`沪上物理贾老师 · 光学期末练习网站已启动：http://localhost:${PORT}`);
  console.log(`教师管理后台密码：${ADMIN_PASSWORD}`);
});
