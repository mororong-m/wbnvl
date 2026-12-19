const SESSION_COOKIE = "wbnvl_session";
const SESSION_TTL_SEC = 60 * 60 * 24 * 30; // 30일
const PBKDF2_ITERS = 100000;
const MAX_REQUEST_BYTES = 12 * 1024 * 1024;
const USERNAME_RE = /^[a-zA-Z0-9가-힣_-]{2,24}$/;

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function logError(event, err, meta = {}) {
  console.error(
    JSON.stringify({
      level: "error",
      event,
      message: err instanceof Error ? err.message : String(err),
      ...meta,
    })
  );
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function buildSessionCookie(token, maxAgeSec, isSecure) {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSec}`,
  ];
  if (isSecure) parts.push("Secure");
  return parts.join("; ");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  const len = Math.floor(hex.length / 2);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function timingSafeEqualBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256Hex(str) {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

async function hashSecretForCompare(str) {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

async function safeStringEqual(a, b) {
  const [ha, hb] = await Promise.all([
    hashSecretForCompare(String(a || "")),
    hashSecretForCompare(String(b || "")),
  ]);
  return timingSafeEqualBytes(ha, hb);
}

async function hashPassword(password, saltHex, iterations = PBKDF2_ITERS) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: hexToBytes(saltHex),
      iterations,
    },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

function randomHex(byteLen) {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

function checkSameOrigin(request) {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return true;
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

async function readJsonBody(request) {
  const lenHeader = request.headers.get("Content-Length");
  if (lenHeader && Number(lenHeader) > MAX_REQUEST_BYTES) {
    throw Object.assign(new Error("요청 데이터가 너무 큽니다."), { status: 413 });
  }
  const text = await request.text();
  if (text.length > MAX_REQUEST_BYTES) {
    throw Object.assign(new Error("요청 데이터가 너무 큽니다."), { status: 413 });
  }
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    throw Object.assign(new Error("올바른 JSON 형식이 아닙니다."), { status: 400 });
  }
}

async function getSessionUser(request, env) {
  const cookies = parseCookies(request.headers.get("Cookie"));
  const rawToken = cookies[SESSION_COOKIE];
  if (!rawToken) return null;

  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now();
  const row = await env.DB.prepare(
    `SELECT u.id, u.username, s.expires_at, s.token_hash
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?1`
  )
    .bind(tokenHash)
    .first();

  if (!row) return null;
  if (row.expires_at <= now) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?1")
      .bind(tokenHash)
      .run();
    return null;
  }
  return { id: row.id, username: row.username, tokenHash: row.token_hash };
}

async function createSession(env, userId) {
  const rawToken = randomHex(32);
  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_SEC * 1000;
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?1, ?2, ?3, ?4)"
  )
    .bind(tokenHash, userId, expiresAt, now)
    .run();
  return rawToken;
}

async function handleApi(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const isSecure = url.protocol === "https:";

  if (!checkSameOrigin(request)) {
    return json({ error: "허용되지 않은 요청 출처입니다." }, 403);
  }

  // 1) 현재 로그인 상태 확인
  if (path === "/api/auth/me" && method === "GET") {
    const user = await getSessionUser(request, env);
    if (!user) return json({ authenticated: false, user: null });
    return json({
      authenticated: true,
      user: { id: user.id, username: user.username },
    });
  }

  // 2) 초대코드 기반 계정 생성
  if (path === "/api/auth/signup" && method === "POST") {
    const expectedInvite = String(env.INVITE_CODE || "").trim();
    if (!expectedInvite) {
      return json({ error: "서버에 초대코드가 설정되어 있지 않습니다." }, 503);
    }

    const body = await readJsonBody(request);
    const inviteCode = String(body.inviteCode || "").trim().normalize("NFC");
    const username = String(body.username || "").trim().normalize("NFC");
    const password = String(body.password || "");

    const inviteOk = await safeStringEqual(inviteCode, expectedInvite.normalize("NFC"));
    if (!inviteOk) {
      return json({ error: "초대코드가 올바르지 않습니다." }, 403);
    }
    if (!USERNAME_RE.test(username)) {
      return json(
        { error: "아이디는 2~24자의 한글·영문·숫자·밑줄(_)·하이픈(-)만 사용할 수 있습니다." },
        400
      );
    }
    if (password.length < 4 || password.length > 128) {
      return json({ error: "비밀번호는 4~128자로 입력해 주세요." }, 400);
    }

    const exists = await env.DB.prepare(
      "SELECT id FROM users WHERE username = ?1"
    )
      .bind(username)
      .first();
    if (exists) {
      return json({ error: "이미 사용 중인 아이디입니다." }, 409);
    }

    const userId = `u_${crypto.randomUUID()}`;
    const saltHex = randomHex(16);
    const hashHex = await hashPassword(password, saltHex, PBKDF2_ITERS);
    const now = Date.now();

    await env.DB.prepare(
      `INSERT INTO users (id, username, password_hash, password_salt, password_iters, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
    )
      .bind(userId, username, hashHex, saltHex, PBKDF2_ITERS, now)
      .run();

    const token = await createSession(env, userId);
    return json(
      { authenticated: true, user: { id: userId, username } },
      201,
      { "Set-Cookie": buildSessionCookie(token, SESSION_TTL_SEC, isSecure) }
    );
  }

  // 3) 로그인
  if (path === "/api/auth/login" && method === "POST") {
    const body = await readJsonBody(request);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    if (!username || !password) {
      return json({ error: "아이디와 비밀번호를 입력해 주세요." }, 400);
    }

    const user = await env.DB.prepare(
      "SELECT id, username, password_hash, password_salt, password_iters FROM users WHERE username = ?1"
    )
      .bind(username)
      .first();

    if (!user) {
      return json({ error: "아이디 또는 비밀번호가 일치하지 않습니다." }, 401);
    }

    const computed = await hashPassword(password, user.password_salt, user.password_iters || PBKDF2_ITERS);
    const ok = timingSafeEqualBytes(hexToBytes(computed), hexToBytes(user.password_hash));
    if (!ok) {
      return json({ error: "아이디 또는 비밀번호가 일치하지 않습니다." }, 401);
    }

    // 만료된 세션 정리 (비차단)
    ctx.waitUntil(
      env.DB.prepare("DELETE FROM sessions WHERE user_id = ?1 AND expires_at <= ?2")
        .bind(user.id, Date.now())
        .run()
    );

    const token = await createSession(env, user.id);
    return json(
      { authenticated: true, user: { id: user.id, username: user.username } },
      200,
      { "Set-Cookie": buildSessionCookie(token, SESSION_TTL_SEC, isSecure) }
    );
  }

  // 4) 로그아웃
  if (path === "/api/auth/logout" && method === "POST") {
    const user = await getSessionUser(request, env);
    if (user) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?1")
        .bind(user.tokenHash)
        .run();
    }
    return json(
      { authenticated: false, user: null },
      200,
      { "Set-Cookie": buildSessionCookie("", 0, isSecure) }
    );
  }

  // 5) 작업실 데이터 불러오기 (로그인 사용자 본인 데이터만)
  if (path === "/api/workspace" && method === "GET") {
    const user = await getSessionUser(request, env);
    if (!user) return json({ error: "로그인이 필요합니다." }, 401);

    const [wsRow, workRes, chRes, setRes] = await env.DB.batch([
      env.DB.prepare("SELECT schema_version, preferences_json, updated_at FROM workspaces WHERE user_id = ?1").bind(user.id),
      env.DB.prepare("SELECT id, data_json FROM works WHERE user_id = ?1").bind(user.id),
      env.DB.prepare("SELECT id, data_json FROM chapters WHERE user_id = ?1").bind(user.id),
      env.DB.prepare("SELECT id, data_json FROM settings WHERE user_id = ?1").bind(user.id),
    ]);

    const meta = wsRow.results && wsRow.results[0];
    const works = (workRes.results || []).map((r) => JSON.parse(r.data_json));
    const chapters = (chRes.results || []).map((r) => JSON.parse(r.data_json));
    const settings = (setRes.results || []).map((r) => JSON.parse(r.data_json));

    if (!meta && works.length === 0 && chapters.length === 0 && settings.length === 0) {
      return json({ hasData: false, user: { id: user.id, username: user.username } });
    }

    return json({
      hasData: true,
      schemaVersion: meta ? meta.schema_version : 6,
      preferences: meta ? JSON.parse(meta.preferences_json) : {},
      works,
      chapters,
      settings,
      updatedAt: meta ? meta.updated_at : 0,
      user: { id: user.id, username: user.username },
    });
  }

  // 6) 작업실 데이터 저장 (사용자 단위 완전 격리, 작품·회차·설정 개별 행 upsert + 삭제 동기화)
  if (path === "/api/workspace" && method === "PUT") {
    const user = await getSessionUser(request, env);
    if (!user) return json({ error: "로그인이 필요합니다." }, 401);

    const body = await readJsonBody(request);
    const works = Array.isArray(body.works) ? body.works : [];
    const chapters = Array.isArray(body.chapters) ? body.chapters : [];
    const settings = Array.isArray(body.settings) ? body.settings : [];
    const preferences = body.preferences && typeof body.preferences === "object" ? body.preferences : {};
    const schemaVersion = Number(body.schemaVersion) || 6;
    const now = Date.now();

    const stmts = [];
    stmts.push(
      env.DB.prepare(
        `INSERT INTO workspaces (user_id, schema_version, preferences_json, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(user_id) DO UPDATE SET
           schema_version = excluded.schema_version,
           preferences_json = excluded.preferences_json,
           updated_at = excluded.updated_at`
      ).bind(user.id, schemaVersion, JSON.stringify(preferences), now)
    );

    const syncTable = (table, items, includeWorkId) => {
      const keepIds = [];
      for (const obj of items) {
        if (!obj || typeof obj.id !== "string" || !obj.id) continue;
        keepIds.push(obj.id);
        const updatedAt = Number(obj.updatedAt) || now;
        if (includeWorkId) {
          const workId = typeof obj.workId === "string" ? obj.workId : "";
          stmts.push(
            env.DB.prepare(
              `INSERT INTO ${table} (user_id, id, work_id, data_json, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5)
               ON CONFLICT(user_id, id) DO UPDATE SET
                 work_id = excluded.work_id,
                 data_json = excluded.data_json,
                 updated_at = excluded.updated_at`
            ).bind(user.id, obj.id, workId, JSON.stringify(obj), updatedAt)
          );
        } else {
          stmts.push(
            env.DB.prepare(
              `INSERT INTO ${table} (user_id, id, data_json, updated_at)
               VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(user_id, id) DO UPDATE SET
                 data_json = excluded.data_json,
                 updated_at = excluded.updated_at`
            ).bind(user.id, obj.id, JSON.stringify(obj), updatedAt)
          );
        }
      }
      return keepIds;
    };

    const [existWorks, existChs, existSets] = await env.DB.batch([
      env.DB.prepare("SELECT id FROM works WHERE user_id = ?1").bind(user.id),
      env.DB.prepare("SELECT id FROM chapters WHERE user_id = ?1").bind(user.id),
      env.DB.prepare("SELECT id FROM settings WHERE user_id = ?1").bind(user.id),
    ]);

    const keepWorkSet = new Set(syncTable("works", works, false));
    const keepChSet = new Set(syncTable("chapters", chapters, true));
    const keepSetSet = new Set(syncTable("settings", settings, true));

    for (const r of existWorks.results || []) {
      if (!keepWorkSet.has(r.id)) {
        stmts.push(env.DB.prepare("DELETE FROM works WHERE user_id = ?1 AND id = ?2").bind(user.id, r.id));
      }
    }
    for (const r of existChs.results || []) {
      if (!keepChSet.has(r.id)) {
        stmts.push(env.DB.prepare("DELETE FROM chapters WHERE user_id = ?1 AND id = ?2").bind(user.id, r.id));
      }
    }
    for (const r of existSets.results || []) {
      if (!keepSetSet.has(r.id)) {
        stmts.push(env.DB.prepare("DELETE FROM settings WHERE user_id = ?1 AND id = ?2").bind(user.id, r.id));
      }
    }

    // D1 batch 실행 (사용자 데이터 전체 원자적 반영)
    await env.DB.batch(stmts);
    return json({ ok: true, updatedAt: now });
  }

  return json({ error: "요청하신 API를 찾을 수 없습니다." }, 404);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env, ctx);
      } catch (err) {
        const status = err && typeof err.status === "number" ? err.status : 500;
        if (status >= 500) {
          logError("api_error", err, { path: url.pathname, method: request.method });
        }
        return json(
          { error: status >= 500 ? "서버 처리 중 오류가 발생했습니다." : err.message },
          status
        );
      }
    }
    return env.ASSETS.fetch(request);
  },
};
