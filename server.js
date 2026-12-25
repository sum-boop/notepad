import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import express from "express";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const INDEX_FILE = path.join(__dirname, "index.html");

// Legacy defaults keep the live app working immediately after upgrade with zero forced migration.
// Override all values via environment variables (see .env.example) for full secret separation.
const SUPABASE_URL = (process.env.SUPABASE_URL || "https://kcqcbeltqkaungbouzsn.supabase.co").trim();
const SUPABASE_ANON_KEY = (process.env.SUPABASE_ANON_KEY || "sb_publishable_tTrZQb4rX9cCcwpLfnfaxg_f1wvVSTZ").trim();
const PASS_SALT = process.env.SYNCPAD_PASS_SALT ?? "syncpad:";
const PASS_HASH = (process.env.SYNCPAD_PASS_HASH || "7c4b6d7a0a17e6ece0ab19256e9dbf7b23b53570b1d0cfffbe9d998eee29a9e1").trim().toLowerCase();
const PASS_SCRYPT = (process.env.SYNCPAD_PASSWORD_SCRYPT || "").trim();
const SESSION_COOKIE = "syncpad_session";
const SESSION_TTL_MS = Math.max(1, Number(process.env.SESSION_TTL_HOURS) || 24) * 60 * 60 * 1000;
const REMEMBER_TTL_MS = Math.max(1, Number(process.env.SESSION_REMEMBER_DAYS) || 30) * 24 * 60 * 60 * 1000;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_MAX_FAILS = 10;
const LOG_RATE_WINDOW_MS = 60 * 1000;
const LOG_RATE_MAX = 30;
const MAX_SESSIONS = 100;

// Structured JSON logger (never logs passwords, tokens, cookies, or API keys).
function logEvent(level, where, details = {}) {
  const entry = { time: new Date().toISOString(), level, where, ...details };
  const line = JSON.stringify(entry);
  if (level === "error") console.error(line);
  else if (level === "warn") console.warn(line);
  else console.log(line);
}

// Constant-time string comparison via equal-length buffers.
function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "hex");
  const bufB = Buffer.from(b, "hex");
  if (!bufA.length || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// Supports scrypt ("salt:hex") when SYNCPAD_PASSWORD_SCRYPT is configured, or legacy salted SHA-256.
function verifyPassword(password) {
  if (typeof password !== "string" || !password || password.length > 512) return false;
  if (PASS_SCRYPT && PASS_SCRYPT.includes(":")) {
    const [salt, expectedHex] = PASS_SCRYPT.split(":");
    if (!salt || !expectedHex) return false;
    const derived = crypto.scryptSync(password, salt, 64).toString("hex");
    return safeEqualHex(derived, expectedHex.toLowerCase());
  }
  const digest = crypto.createHash("sha256").update(PASS_SALT + password).digest("hex");
  return safeEqualHex(digest, PASS_HASH);
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function parseCookies(header) {
  const out = {};
  if (!header || typeof header !== "string") return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  }
  return out;
}

function isHttpsRequest(req) {
  const proto = req.get("x-forwarded-proto");
  if (proto) return proto.split(",")[0].trim() === "https";
  return Boolean(req.secure);
}

function clientKey(req) {
  const fwd = req.get("x-forwarded-for");
  if (fwd) return fwd.split(",")[0].trim();
  return req.socket?.remoteAddress || "unknown";
}

function setSessionCookie(req, res, token, maxAgeMs) {
  const secure = isHttpsRequest(req);
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    `SameSite=${secure ? "None" : "Lax"}`,
    `Max-Age=${Math.floor(maxAgeMs / 1000)}`
  ];
  if (secure) parts.push("Secure");
  res.setHeader("Set-Cookie", parts.join("; "));
}

function clearSessionCookie(req, res) {
  const secure = isHttpsRequest(req);
  const parts = [
    `${SESSION_COOKIE}=`,
    "Path=/",
    "HttpOnly",
    `SameSite=${secure ? "None" : "Lax"}`,
    "Max-Age=0"
  ];
  if (secure) parts.push("Secure");
  res.setHeader("Set-Cookie", parts.join("; "));
}

// In-memory sessions & sliding-window rate limits (zero external dependencies).
const sessions = new Map(); // tokenHash -> { role: "owner", createdAt, expiresAt }
const authFails = new Map(); // ip -> { count, resetAt }
const logHits = new Map(); // ip -> { count, resetAt }

function pruneExpired() {
  const now = Date.now();
  for (const [k, s] of sessions) if (s.expiresAt <= now) sessions.delete(k);
  for (const [k, r] of authFails) if (r.resetAt <= now) authFails.delete(k);
  for (const [k, r] of logHits) if (r.resetAt <= now) logHits.delete(k);
}
setInterval(pruneExpired, 10 * 60 * 1000).unref();

function getSession(req) {
  const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  if (!token || token.length < 32) return null;
  const key = hashToken(token);
  const s = sessions.get(key);
  if (!s) return null;
  if (s.expiresAt <= Date.now()) {
    sessions.delete(key);
    return null;
  }
  return { key, ...s };
}

function createSession(remember) {
  pruneExpired();
  if (sessions.size >= MAX_SESSIONS) {
    const oldest = sessions.keys().next().value;
    if (oldest) sessions.delete(oldest);
  }
  const token = crypto.randomBytes(32).toString("hex");
  const ttl = remember ? REMEMBER_TTL_MS : SESSION_TTL_MS;
  sessions.set(hashToken(token), {
    role: "owner",
    createdAt: Date.now(),
    expiresAt: Date.now() + ttl
  });
  return { token, ttl };
}

function checkRate(map, ip, max, windowMs) {
  const now = Date.now();
  const entry = map.get(ip);
  if (!entry || entry.resetAt <= now) return { limited: false, remaining: max, retryAfter: 0 };
  if (entry.count >= max) {
    return { limited: true, remaining: 0, retryAfter: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
  }
  return { limited: false, remaining: max - entry.count, retryAfter: 0 };
}

function recordHit(map, ip, windowMs) {
  const now = Date.now();
  const entry = map.get(ip);
  if (!entry || entry.resetAt <= now) {
    map.set(ip, { count: 1, resetAt: now + windowMs });
    return 1;
  }
  entry.count += 1;
  return entry.count;
}

function requireCsrfHeader(req, res, next) {
  if (req.get("x-syncpad-client") !== "1") {
    return res.status(403).json({ error: "Missing client verification header" });
  }
  next();
}

function requireOwner(req, res, next) {
  const session = getSession(req);
  if (!session || session.role !== "owner") {
    return res.status(401).json({ error: "Unauthorized" });
  }
  req.session = session;
  next();
}

// Cache index.html + gzipped buffer in memory, automatically refreshing if mtime changes.
let htmlCache = { mtimeMs: 0, raw: null, gzip: null };
function getIndexPayload() {
  const stat = fs.statSync(INDEX_FILE);
  if (htmlCache.raw && htmlCache.mtimeMs === stat.mtimeMs) return htmlCache;
  const raw = fs.readFileSync(INDEX_FILE);
  const gzip = zlib.gzipSync(raw, { level: 6 });
  htmlCache = { mtimeMs: stat.mtimeMs, raw, gzip };
  return htmlCache;
}

function sendJson(req, res, status, body) {
  const raw = Buffer.from(JSON.stringify(body));
  res.status(status);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Vary", "Accept-Encoding");
  const accept = req.get("accept-encoding") || "";
  if (raw.length > 512 && /\bgzip\b/i.test(accept)) {
    res.setHeader("Content-Encoding", "gzip");
    return res.end(zlib.gzipSync(raw, { level: 6 }));
  }
  return res.end(raw);
}

function sendIndex(req, res) {
  const { raw, gzip } = getIndexPayload();
  res.status(200);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Vary", "Accept-Encoding");
  const accept = req.get("accept-encoding") || "";
  if (/\bgzip\b/i.test(accept)) {
    res.setHeader("Content-Encoding", "gzip");
    return res.end(gzip);
  }
  return res.end(raw);
}

export function createApp() {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);

  // Security headers (no X-Frame-Options: DENY so embedded previews continue to render).
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), payment=()");
    next();
  });

  app.use("/api", express.json({ limit: "16kb" }));

  // Lightweight health check
  app.get("/api/health", (req, res) => {
    sendJson(req, res, 200, { ok: true });
  });

  // Check current owner session
  app.get("/api/auth/session", (req, res) => {
    const session = getSession(req);
    if (!session) return sendJson(req, res, 401, { authenticated: false });
    return sendJson(req, res, 200, { authenticated: true, role: session.role });
  });

  // Unlock with rate limiting, constant-time password check, and HttpOnly session cookie
  app.post("/api/auth/unlock", requireCsrfHeader, (req, res) => {
    const ip = clientKey(req);
    const rate = checkRate(authFails, ip, RATE_MAX_FAILS, RATE_WINDOW_MS);
    if (rate.limited) {
      res.setHeader("Retry-After", String(rate.retryAfter));
      logEvent("warn", "auth.unlock", { reason: "rate_limited", ip });
      return sendJson(req, res, 429, { error: `Too many attempts. Try again in ${Math.ceil(rate.retryAfter / 60)} min.` });
    }
    const password = typeof req.body?.password === "string" ? req.body.password : "";
    const remember = Boolean(req.body?.remember);
    if (!verifyPassword(password)) {
      const fails = recordHit(authFails, ip, RATE_WINDOW_MS);
      logEvent("warn", "auth.unlock", { reason: "invalid_password", fails });
      return sendJson(req, res, 401, { error: "Wrong password. Try again." });
    }
    authFails.delete(ip);
    const { token, ttl } = createSession(remember);
    setSessionCookie(req, res, token, ttl);
    logEvent("info", "auth.unlock", { role: "owner", remember });
    return sendJson(req, res, 200, {
      ok: true,
      role: "owner",
      config: { supabaseUrl: SUPABASE_URL, supabaseAnonKey: SUPABASE_ANON_KEY }
    });
  });

  // Lock & invalidate session server-side
  app.post("/api/auth/lock", requireCsrfHeader, (req, res) => {
    const session = getSession(req);
    if (session) sessions.delete(session.key);
    clearSessionCookie(req, res);
    return sendJson(req, res, 200, { ok: true });
  });

  // RBAC-protected app config (never sent before owner session is verified)
  app.get("/api/config", requireOwner, (req, res) => {
    return sendJson(req, res, 200, {
      role: req.session.role,
      supabaseUrl: SUPABASE_URL,
      supabaseAnonKey: SUPABASE_ANON_KEY
    });
  });

  // Rate-limited structured error logging endpoint (sanitized fields only)
  app.post("/api/log", requireCsrfHeader, (req, res) => {
    const ip = clientKey(req);
    const rate = checkRate(logHits, ip, LOG_RATE_MAX, LOG_RATE_WINDOW_MS);
    if (rate.limited) return sendJson(req, res, 429, { error: "Rate limited" });
    recordHit(logHits, ip, LOG_RATE_WINDOW_MS);

    const b = req.body;
    if (!b || typeof b !== "object" || typeof b.where !== "string" || typeof b.message !== "string") {
      return sendJson(req, res, 400, { error: "Invalid log payload" });
    }
    const clean = (v, n = 160) => (typeof v === "string" ? v.replace(/[\r\n]+/g, " ").slice(0, n) : undefined);
    const session = getSession(req);
    logEvent("error", clean(b.where, 60) || "client", {
      action: clean(b.action, 60),
      target: clean(b.target, 80),
      code: clean(b.code, 40),
      message: clean(b.message, 300),
      role: session?.role || "anon"
    });
    return sendJson(req, res, 202, { ok: true });
  });

  // Never expose server.js, package.json, .env, or unknown /api routes
  app.use("/api", (req, res) => sendJson(req, res, 404, { error: "Not found" }));

  app.get(["/", "/index.html"], sendIndex);
  app.use((req, res) => {
    if (req.method === "GET" || req.method === "HEAD") return sendIndex(req, res);
    res.status(404).end();
  });

  // Centralized error handler (handles bad JSON bodies cleanly)
  app.use((err, req, res, _next) => {
    const status = err?.status || err?.statusCode || 500;
    logEvent("error", "server.middleware", { status, message: err?.message || "Unknown error" });
    if (req.path.startsWith("/api")) {
      return sendJson(req, res, status >= 400 && status < 600 ? status : 500, {
        error: status === 400 || status === 413 ? "Invalid request body" : "Server error"
      });
    }
    res.status(status).type("text/plain").send("Server error");
  });

  return app;
}

// Allow importing createApp() in tests without binding a port.
const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectRun) {
  const app = createApp();
  app.listen(PORT, HOST, () => {
    logEvent("info", "server.start", { host: HOST, port: PORT, scryptEnabled: Boolean(PASS_SCRYPT) });
  });
}
