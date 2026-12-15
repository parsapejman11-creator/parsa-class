import { DurableObject } from "cloudflare:workers";

const MAX_FILE_BYTES = 20 * 1024 * 1024; // حداکثر ۲۰ مگابایت برای هر فایل/PDF
const CHUNK_SIZE = 256 * 1024; // تقسیم به قطعات ۲۵۶ کیلوبایتی در SQLite
const TOKEN_TTL_SEC = 12 * 3600; // اعتبار ۱۲ ساعته نشست ورود

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function utf8ToB64Url(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64UrlToUtf8(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function hmacSignB64Url(secret, text) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(text)));
  let bin = "";
  for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const key = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const enc = new TextEncoder();
  const [m1, m2] = await Promise.all([
    crypto.subtle.sign("HMAC", key, enc.encode(a)),
    crypto.subtle.sign("HMAC", key, enc.encode(b)),
  ]);
  const b1 = new Uint8Array(m1);
  const b2 = new Uint8Array(m2);
  let diff = 0;
  for (let i = 0; i < b1.length; i++) diff |= b1[i] ^ b2[i];
  return diff === 0;
}

function getSigningSecret(env) {
  return String(env.SESSION_SECRET || env.ADMIN_PASS || "").trim();
}

async function createSessionToken(env, payload) {
  const secret = getSigningSecret(env);
  const body = utf8ToB64Url(
    JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + TOKEN_TTL_SEC })
  );
  const sig = await hmacSignB64Url(secret, body);
  return `${body}.${sig}`;
}

async function verifySessionToken(env, token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const secret = getSigningSecret(env);
  if (!secret) return null;
  const expected = await hmacSignB64Url(secret, parts[0]);
  if (!(await safeEqual(parts[1], expected))) return null;
  try {
    const data = JSON.parse(b64UrlToUtf8(parts[0]));
    if (!data.exp || Math.floor(Date.now() / 1000) > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function extractToken(request, url) {
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ")) return auth.slice(7).trim();
  return url.searchParams.get("token") || "";
}

function formatTimeFa() {
  return new Intl.DateTimeFormat("fa-IR-u-ca-persian", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
    timeZone: "Asia/Tehran",
  }).format(new Date());
}

export class ClassroomDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.initSchema();
  }

  initSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS students (
        national_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        password TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id TEXT NOT NULL,
        sender_name TEXT NOT NULL,
        sender_role TEXT NOT NULL,
        text TEXT NOT NULL,
        reply_to TEXT,
        ts TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS files (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        mime TEXT NOT NULL,
        size INTEGER NOT NULL,
        uploader TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS file_chunks (
        file_id TEXT NOT NULL,
        chunk_index INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (file_id, chunk_index)
      );
    `);

    /* مقداردهی اولیه ۳۰ دانش‌آموز نمونه در اولین اجرا */
    const cnt = this.sql.exec("SELECT COUNT(*) AS c FROM students").toArray();
    if (!cnt.length || Number(cnt[0].c) === 0) {
      for (let i = 1; i <= 30; i++) {
        const nid = String(1000000000 + i);
        this.sql.exec(
          "INSERT INTO students (national_id, name, password) VALUES (?, ?, ?)",
          nid,
          `دانش‌آموز ${i}`,
          "1234"
        );
      }
    }
  }

  getMeta(k, fallback = "") {
    const r = this.sql.exec("SELECT v FROM meta WHERE k = ?", k).toArray();
    return r.length ? r[0].v : fallback;
  }

  setMeta(k, v) {
    this.sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)", k, String(v));
  }

  getOnlineUsers() {
    const list = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.userId) list.push(att);
    }
    return list;
  }

  broadcast(obj, excludeUserId = null) {
    const raw = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (excludeUserId && att?.userId === excludeUserId) continue;
      try {
        ws.send(raw);
      } catch {}
    }
  }

  sendToUser(userId, obj) {
    const raw = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att?.userId === userId) {
        try {
          ws.send(raw);
        } catch {}
      }
    }
  }

  getFilesList() {
    return this.sql
      .exec("SELECT id, name, mime, size, uploader, created_at FROM files ORDER BY rowid DESC LIMIT 30")
      .toArray();
  }

  getActiveFile() {
    const id = this.getMeta("active_file_id", "");
    if (!id) return null;
    const rows = this.sql
      .exec("SELECT id, name, mime, size, uploader, created_at FROM files WHERE id = ?", id)
      .toArray();
    return rows.length ? rows[0] : null;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;

    /* ۱. ورود (کد ملی دانش‌آموز یا رمز اختصاصی مدرس) */
    if (path === "/api/login" && request.method === "POST") {
      const adminPass = String(this.env.ADMIN_PASS || "").trim();
      if (!adminPass) {
        return jsonRes({ ok: false, error: "متغیر ADMIN_PASS در تنظیمات کلودفلر ثبت نشده است." }, 500);
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonRes({ ok: false, error: "درخواست نامعتبر است." }, 400);
      }

      const role = body.role === "admin" ? "admin" : "student";
      const password = String(body.password || "").trim();

      if (role === "admin") {
        if (!(await safeEqual(password, adminPass))) {
          return jsonRes({ ok: false, error: "رمز مدیر اشتباه است." }, 401);
        }
        const name = String(body.name || "مدرس کلاس").trim().slice(0, 40) || "مدرس کلاس";
        const user = { userId: "admin", nationalId: "ADMIN", name, role: "admin" };
        const token = await createSessionToken(this.env, user);
        return jsonRes({ ok: true, token, user });
      }

      const nationalId = String(body.nationalId || "").replace(/\D/g, "");
      if (!nationalId || !password) {
        return jsonRes({ ok: false, error: "کد ملی و رمز عبور را وارد کنید." }, 400);
      }
      const rows = this.sql
        .exec("SELECT national_id, name, password FROM students WHERE national_id = ?", nationalId)
        .toArray();
      if (!rows.length || !(await safeEqual(password, String(rows[0].password)))) {
        return jsonRes({ ok: false, error: "کد ملی یا رمز عبور اشتباه است." }, 401);
      }

      const user = {
        userId: `st_${rows[0].national_id}`,
        nationalId: rows[0].national_id,
        name: rows[0].name,
        role: "student",
      };
      const token = await createSessionToken(this.env, user);
      return jsonRes({ ok: true, token, user });
    }

    /* بررسی نشست برای سایر مسیرها */
    const session = await verifySessionToken(this.env, extractToken(request, url));
    if (!session) {
      return jsonRes({ ok: false, error: "نشست نامعتبر است. دوباره وارد شوید." }, 401);
    }

    /* ۲. دریافت و بروزرسانی لیست اکسل دانش‌آموزان (فقط مدرس) */
    if (path === "/api/roster") {
      if (session.role !== "admin") {
        return jsonRes({ ok: false, error: "فقط مدرس به لیست دانش‌آموزان دسترسی دارد." }, 403);
      }
      if (request.method === "GET") {
        const students = this.sql
          .exec("SELECT national_id AS nationalId, name, password FROM students ORDER BY national_id ASC")
          .toArray();
        return jsonRes({ ok: true, students });
      }
      if (request.method === "POST") {
        let body;
        try {
          body = await request.json();
        } catch {
          return jsonRes({ ok: false, error: "داده نامعتبر است." }, 400);
        }
        const list = Array.isArray(body.students) ? body.students : [];
        if (!list.length || list.length > 100) {
          return jsonRes({ ok: false, error: "تعداد دانش‌آموزان باید بین ۱ تا ۱۰۰ نفر باشد." }, 400);
        }
        this.sql.exec("DELETE FROM students");
        let saved = 0;
        for (const row of list) {
          const nid = String(row.nationalId || "").replace(/\D/g, "");
          const name = String(row.name || "").trim().slice(0, 60);
          const pass = String(row.password || "").trim().slice(0, 40);
          if (nid && name && pass) {
            this.sql.exec(
              "INSERT OR REPLACE INTO students (national_id, name, password) VALUES (?, ?, ?)",
              nid,
              name,
              pass
            );
            saved++;
          }
        }
        return jsonRes({ ok: true, count: saved });
      }
    }

    /* ۳. آپلود فایل و PDF (مدرس یا دانش‌آموز دارای مجوز آپلود) */
    if (path === "/api/upload" && request.method === "POST") {
      const online = this.getOnlineUsers().find((u) => u.userId === session.userId);
      const allowed = session.role === "admin" || Boolean(online?.canUpload);
      if (!allowed) {
        return jsonRes({ ok: false, error: "شما مجوز آپلود فایل ندارید." }, 403);
      }

      const form = await request.formData();
      const file = form.get("file");
      if (!file || typeof file.arrayBuffer !== "function") {
        return jsonRes({ ok: false, error: "فایلی انتخاب نشده است." }, 400);
      }
      if (file.size > MAX_FILE_BYTES) {
        return jsonRes({ ok: false, error: "حداکثر حجم مجاز فایل ۲۰ مگابایت است." }, 413);
      }

      const fileId = crypto.randomUUID().replace(/-/g, "").slice(0, 16);
      const mime = file.type || "application/octet-stream";
      const fileName = String(file.name || "file").slice(0, 120);
      const bytes = new Uint8Array(await file.arrayBuffer());

      this.sql.exec(
        "INSERT INTO files (id, name, mime, size, uploader, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        fileId,
        fileName,
        mime,
        bytes.byteLength,
        session.name,
        formatTimeFa()
      );

      let idx = 0;
      for (let offset = 0; offset < bytes.byteLength; offset += CHUNK_SIZE) {
        const chunk = bytes.subarray(offset, Math.min(offset + CHUNK_SIZE, bytes.byteLength));
        this.sql.exec(
          "INSERT INTO file_chunks (file_id, chunk_index, data) VALUES (?, ?, ?)",
          fileId,
          idx++,
          chunk
        );
      }

      /* حذف فایل‌های خیلی قدیمی اگر بیش از ۱۵ فایل شد برای مدیریت فضا */
      const oldFiles = this.sql
        .exec("SELECT id FROM files ORDER BY rowid DESC LIMIT -1 OFFSET 15")
        .toArray();
      for (const old of oldFiles) {
        this.sql.exec("DELETE FROM file_chunks WHERE file_id = ?", old.id);
        this.sql.exec("DELETE FROM files WHERE id = ?", old.id);
      }

      this.setMeta("active_file_id", fileId);
      const activeFile = this.getActiveFile();
      this.broadcast({ type: "files_update", files: this.getFilesList(), activeFile });
      return jsonRes({ ok: true, file: activeFile });
    }

    /* ۴. دریافت و نمایش فایل/PDF آپلودشده */
    if (path.startsWith("/api/file/") && request.method === "GET") {
      const fileId = path.slice("/api/file/".length).replace(/[^a-zA-Z0-9_-]/g, "");
      const metaRows = this.sql
        .exec("SELECT id, name, mime, size FROM files WHERE id = ?", fileId)
        .toArray();
      if (!metaRows.length) return new Response("Not Found", { status: 404 });
      const meta = metaRows[0];

      const chunks = this.sql
        .exec("SELECT data FROM file_chunks WHERE file_id = ? ORDER BY chunk_index ASC", fileId)
        .toArray();

      const stream = new ReadableStream({
        start(controller) {
          for (const c of chunks) {
            controller.enqueue(new Uint8Array(c.data));
          }
          controller.close();
        },
      });

      return new Response(stream, {
        headers: {
          "Content-Type": meta.mime || "application/octet-stream",
          "Content-Disposition": `inline; filename="file"; filename*=UTF-8''${encodeURIComponent(meta.name)}`,
          "Cache-Control": "private, max-age=3600",
        },
      });
    }

    /* ۵. اتصال WebSocket زنده برای چت، مجوزها و سیگنالینگ صدا */
    if (path === "/ws") {
      if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket", { status: 426 });
      }

      /* بستن اتصال تکراری قبلی همین کاربر (مثلاً هنگام رفرش صفحه) */
      for (const oldWs of this.ctx.getWebSockets()) {
        const oldAtt = oldWs.deserializeAttachment();
        if (oldAtt?.userId === session.userId) {
          try {
            oldWs.close(1000, "reconnected");
          } catch {}
        }
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);

      const att = {
        userId: session.userId,
        nationalId: session.nationalId,
        name: session.name,
        role: session.role,
        canMic: session.role === "admin",
        canUpload: session.role === "admin",
        micActive: false,
        handRaised: false,
      };
      server.serializeAttachment(att);

      const recentMsgs = this.sql
        .exec(
          "SELECT id, sender_id AS senderId, sender_name AS senderName, sender_role AS senderRole, text, reply_to AS replyTo, ts FROM messages ORDER BY id DESC LIMIT 80"
        )
        .toArray()
        .reverse();

      server.send(
        JSON.stringify({
          type: "init",
          me: att,
          classTitle: this.getMeta("class_title", "کلاس آنلاین"),
          chatLocked: this.getMeta("chat_locked", "0") === "1",
          users: this.getOnlineUsers(),
          messages: recentMsgs,
          files: this.getFilesList(),
          activeFile: this.getActiveFile(),
        })
      );

      this.broadcast({ type: "users", users: this.getOnlineUsers() });
      return new Response(null, { status: 101, webSocket: client });
    }

    return new Response("Not Found", { status: 404 });
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > 65536) return;
    const me = ws.deserializeAttachment();
    if (!me) return;

    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }

    const type = msg.type;

    if (type === "ping") {
      ws.send(JSON.stringify({ type: "pong" }));
      return;
    }

    /* ارسال پیام در چت زنده */
    if (type === "chat") {
      const chatLocked = this.getMeta("chat_locked", "0") === "1";
      if (chatLocked && me.role !== "admin") return;
      const text = String(msg.text || "").trim().slice(0, 1000);
      if (!text) return;
      const replyTo = msg.replyTo ? JSON.stringify(msg.replyTo).slice(0, 300) : null;
      const ts = formatTimeFa();

      this.sql.exec(
        "INSERT INTO messages (sender_id, sender_name, sender_role, text, reply_to, ts) VALUES (?, ?, ?, ?, ?, ?)",
        me.userId,
        me.name,
        me.role,
        text,
        replyTo,
        ts
      );
      this.sql.exec("DELETE FROM messages WHERE id NOT IN (SELECT id FROM messages ORDER BY id DESC LIMIT 150)");
      const lastId = this.sql.exec("SELECT MAX(id) AS id FROM messages").toArray()[0]?.id || Date.now();

      this.broadcast({
        type: "chat",
        message: {
          id: lastId,
          senderId: me.userId,
          senderName: me.name,
          senderRole: me.role,
          text,
          replyTo,
          ts,
        },
      });
      return;
    }

    /* بالا بردن دست توسط دانش‌آموز */
    if (type === "hand") {
      me.handRaised = Boolean(msg.raised);
      ws.serializeAttachment(me);
      this.broadcast({ type: "users", users: this.getOnlineUsers() });
      return;
    }

    /* تغییر وضعیت میکروفون (فقط مدرس یا دانش‌آموز دارای مجوز) */
    if (type === "mic_state") {
      if (me.role !== "admin" && !me.canMic) return;
      me.micActive = Boolean(msg.active);
      ws.serializeAttachment(me);
      this.broadcast({ type: "users", users: this.getOnlineUsers() });
      this.broadcast({ type: "mic_state", userId: me.userId, active: me.micActive }, me.userId);
      return;
    }

    /* انتخاب فایل روی تخته */
    if (type === "select_file") {
      if (me.role !== "admin" && !me.canUpload) return;
      const fileId = String(msg.fileId || "");
      this.setMeta("active_file_id", fileId);
      this.broadcast({ type: "files_update", files: this.getFilesList(), activeFile: this.getActiveFile() });
      return;
    }

    /* سیگنالینگ WebRTC برای انتقال صدای زنده */
    if (type === "rtc_offer" || type === "rtc_answer" || type === "rtc_ice" || type === "rtc_request") {
      if (type === "rtc_offer" && me.role !== "admin" && !me.canMic) return;
      const targetId = String(msg.to || "");
      if (!targetId) return;
      this.sendToUser(targetId, {
        type,
        from: me.userId,
        fromName: me.name,
        payload: msg.payload,
      });
      return;
    }

    /* دستورات انحصاری مدرس */
    if (me.role !== "admin") return;

    if (type === "lock_chat") {
      const locked = Boolean(msg.locked);
      this.setMeta("chat_locked", locked ? "1" : "0");
      this.broadcast({ type: "chat_lock", locked });
      return;
    }

    if (type === "set_title") {
      const title = String(msg.title || "کلاس آنلاین").trim().slice(0, 60) || "کلاس آنلاین";
      this.setMeta("class_title", title);
      this.broadcast({ type: "class_title", title });
      return;
    }

    if (type === "set_perm") {
      const targetId = String(msg.targetId || "");
      const perm = msg.perm;
      const value = Boolean(msg.value);
      for (const s of this.ctx.getWebSockets()) {
        const att = s.deserializeAttachment();
        if (att?.userId === targetId && att.role !== "admin") {
          if (perm === "mic") {
            att.canMic = value;
            if (!value) att.micActive = false;
            if (value) att.handRaised = false;
          }
          if (perm === "upload") att.canUpload = value;
          s.serializeAttachment(att);
          s.send(JSON.stringify({ type: "perm_update", me: att }));
        }
      }
      this.broadcast({ type: "users", users: this.getOnlineUsers() });
      return;
    }

    if (type === "kick") {
      const targetId = String(msg.targetId || "");
      for (const s of this.ctx.getWebSockets()) {
        const att = s.deserializeAttachment();
        if (att?.userId === targetId && att.role !== "admin") {
          try {
            s.send(JSON.stringify({ type: "kicked" }));
            s.close(4001, "kicked");
          } catch {}
        }
      }
      this.broadcast({ type: "users", users: this.getOnlineUsers() });
    }
  }

  webSocketClose(ws) {
    try {
      ws.close();
    } catch {}
    this.broadcast({ type: "users", users: this.getOnlineUsers() });
  }

  webSocketError(ws) {
    try {
      ws.close();
    } catch {}
    this.broadcast({ type: "users", users: this.getOnlineUsers() });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/") || url.pathname === "/ws") {
      if (!env.CLASS_DO) {
        return jsonRes({ ok: false, error: "Durable Object CLASS_DO متصل نیست." }, 500);
      }
      const stub = env.CLASS_DO.get(env.CLASS_DO.idFromName("main-classroom-v1"));
      return stub.fetch(request);
    }
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("Frontend public/index.html not uploaded yet.", { status: 404 });
  },
};
