import {
  jsonResponse,
  getAdminPassword,
  signAdminToken,
  verifyAdminToken,
  normalizeCode,
  randomCodeSegment,
  getAllCodes,
  saveAllCodes,
} from './_auth.js';

async function requireAdmin(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const secret = getAdminPassword(env);
  return await verifyAdminToken(token, secret);
}

export async function onRequestPost({ request, env }) {
  if (!env || !env.CODES_KV) {
    return jsonResponse(
      { ok: false, error: '服务器尚未绑定 CODES_KV 数据库，请先在 Cloudflare 后台绑定 KV。' },
      500
    );
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: '请求格式错误' }, 400);
  }

  const action = body.action;

  // Admin login
  if (action === 'login') {
    const pwd = String(body.password || '').trim();
    const expected = getAdminPassword(env);
    if (pwd !== expected) {
      return jsonResponse({ ok: false, error: '管理员密码错误' }, 401);
    }
    const token = await signAdminToken(expected);
    return jsonResponse({ ok: true, token });
  }

  // All other actions require valid admin token
  const authed = await requireAdmin(request, env);
  if (!authed) {
    return jsonResponse({ ok: false, error: '管理员登录已过期，请重新登录' }, 401);
  }

  if (action === 'list') {
    const index = await getAllCodes(env.CODES_KV);
    const records = await Promise.all(
      index.map(async (code) => {
        const raw = await env.CODES_KV.get(`code:${code}`);
        if (!raw) return null;
        try {
          return JSON.parse(raw);
        } catch {
          return null;
        }
      })
    );
    const valid = records.filter(Boolean).sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
    return jsonResponse({ ok: true, codes: valid });
  }

  if (action === 'generate') {
    const count = Math.min(Math.max(parseInt(body.count, 10) || 1, 1), 100);
    const prefix = normalizeCode(body.prefix || 'JIA') || 'JIA';
    const notesRaw = String(body.notes || '');
    const noteLines = notesRaw
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    const index = await getAllCodes(env.CODES_KV);
    const existingSet = new Set(index);
    const created = [];
    const now = new Date().toISOString();

    for (let i = 0; i < count; i++) {
      let code = '';
      for (let attempt = 0; attempt < 20; attempt++) {
        const candidate = `${prefix}-${randomCodeSegment(4)}-${randomCodeSegment(4)}`;
        if (!existingSet.has(candidate)) {
          code = candidate;
          existingSet.add(candidate);
          break;
        }
      }
      if (!code) continue;

      const note = noteLines.length > 0 ? (noteLines[i] || noteLines[0]) : '';
      const record = {
        code,
        note,
        studentName: '',
        status: 'unused',
        boundDeviceId: null,
        boundDeviceInfo: '',
        createdAt: now,
        boundAt: null,
        lastLoginAt: null,
      };
      await env.CODES_KV.put(`code:${code}`, JSON.stringify(record));
      index.unshift(code);
      created.push(record);
    }

    await saveAllCodes(env.CODES_KV, index);
    return jsonResponse({ ok: true, created });
  }

  if (action === 'reset' || action === 'revoke' || action === 'enable' || action === 'delete') {
    const code = normalizeCode(body.code);
    if (!code) return jsonResponse({ ok: false, error: '缺少密码参数' }, 400);

    if (action === 'delete') {
      await env.CODES_KV.delete(`code:${code}`);
      const index = (await getAllCodes(env.CODES_KV)).filter((c) => c !== code);
      await saveAllCodes(env.CODES_KV, index);
      return jsonResponse({ ok: true });
    }

    const raw = await env.CODES_KV.get(`code:${code}`);
    if (!raw) return jsonResponse({ ok: false, error: '未找到该密码' }, 404);
    const record = JSON.parse(raw);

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

    await env.CODES_KV.put(`code:${code}`, JSON.stringify(record));
    return jsonResponse({ ok: true, record });
  }

  return jsonResponse({ ok: false, error: '不支持的操作' }, 400);
}
