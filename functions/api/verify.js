import { jsonResponse, normalizeCode } from './_auth.js';

export async function onRequestGet({ env }) {
  return jsonResponse({
    ok: true,
    mode: 'cloud',
    kvReady: Boolean(env && env.CODES_KV),
  });
}

export async function onRequestPost({ request, env }) {
  if (!env || !env.CODES_KV) {
    return jsonResponse(
      { ok: false, error: '服务器尚未绑定 CODES_KV 数据库，请按部署说明完成 KV 绑定。' },
      500
    );
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: '请求格式错误' }, 400);
  }

  const code = normalizeCode(body.code);
  const deviceId = String(body.deviceId || '').trim();
  const deviceInfo = String(body.deviceInfo || '未知设备').slice(0, 120);
  const studentName = String(body.studentName || '').trim().slice(0, 40);

  if (!code || !deviceId) {
    return jsonResponse({ ok: false, error: '请输入有效的专属学习密码' }, 400);
  }

  const kvKey = `code:${code}`;
  const raw = await env.CODES_KV.get(kvKey);
  if (!raw) {
    return jsonResponse({ ok: false, error: '密码不存在，请核对是否输入有误或联系贾老师获取' }, 404);
  }

  let record;
  try {
    record = JSON.parse(raw);
  } catch {
    return jsonResponse({ ok: false, error: '密码记录异常，请联系贾老师' }, 500);
  }

  if (record.status === 'revoked') {
    return jsonResponse({ ok: false, error: '该密码已被老师停用，无法继续访问' }, 403);
  }

  const now = new Date().toISOString();

  // Case 1: Unused -> bind to this single device
  if (!record.boundDeviceId) {
    record.boundDeviceId = deviceId;
    record.boundDeviceInfo = deviceInfo;
    record.boundAt = now;
    record.lastLoginAt = now;
    record.status = 'bound';
    if (studentName && !record.studentName) {
      record.studentName = studentName;
    }
    await env.CODES_KV.put(kvKey, JSON.stringify(record));
    return jsonResponse({
      ok: true,
      code: record.code,
      studentName: record.studentName || record.note || '',
      boundAt: record.boundAt,
      firstBind: true,
    });
  }

  // Case 2: Already bound to the SAME device -> allow re-entry
  if (record.boundDeviceId === deviceId) {
    record.lastLoginAt = now;
    if (studentName && !record.studentName) {
      record.studentName = studentName;
    }
    await env.CODES_KV.put(kvKey, JSON.stringify(record));
    return jsonResponse({
      ok: true,
      code: record.code,
      studentName: record.studentName || record.note || '',
      boundAt: record.boundAt,
      firstBind: false,
    });
  }

  // Case 3: Bound to a DIFFERENT device -> block!
  return jsonResponse(
    {
      ok: false,
      error: '该密码已被其他设备绑定使用（每个密码仅限一人使用）。如需更换设备，请联系贾老师在后台为您解绑重置。',
      codeLocked: true,
    },
    403
  );
}
