import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import express from "express";
import { GoogleGenAI } from "@google/genai";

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
const TINYASR_API_URL = (process.env.TINYASR_API_URL || "").trim();
const TINYASR_API_KEY = (process.env.TINYASR_API_KEY || "").trim();
const TINYASR_TIMEOUT_MS = Math.min(60000, Math.max(5000, Number(process.env.TINYASR_TIMEOUT_MS) || 30000));
const PROMPT_TIMEOUT_MS = 20000;
const PROMPT_MAX_CHARS = 8000;
const PROMPT_RATE_WINDOW_MS = 60 * 1000;
const PROMPT_RATE_MAX = 20;
const TRANSCRIBE_MAX_BYTES = 10 * 1024 * 1024;
const TRANSCRIBE_RATE_WINDOW_MS = 60 * 1000;
const TRANSCRIBE_RATE_MAX = 20;
const SESSION_COOKIE = "syncpad_session";
const SESSION_TTL_MS = Math.max(1, Number(process.env.SESSION_TTL_HOURS) || 24) * 60 * 60 * 1000;
const REMEMBER_TTL_MS = Math.max(1, Number(process.env.SESSION_REMEMBER_DAYS) || 30) * 24 * 60 * 60 * 1000;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_MAX_FAILS = 10;
const LOG_RATE_WINDOW_MS = 60 * 1000;
const LOG_RATE_MAX = 30;
const MAX_SESSIONS = 100;

function parseSafeTinyAsrUrl(raw) {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    // Block cloud link-local metadata endpoints even for admin-configured URLs.
    if (host === "169.254.169.254" || host === "metadata.google.internal" || host === "metadata") return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

function getTinyAsrEndpoint() {
  return parseSafeTinyAsrUrl((process.env.TINYASR_API_URL || TINYASR_API_URL).trim());
}

const PROMPT_STYLES = {
  detailed: "Write a clear, well-structured, detailed AI prompt with Goal, key requirements, constraints, and expected output format when helpful.",
  concise: "Write a short, punchy, crystal-clear AI prompt or message in 1 to 3 sentences with zero fluff.",
  coding: "Write a crisp software-engineering prompt specifying the goal, expected behavior, edge cases, constraints, and deliverables so a coding assistant can execute it accurately. If the user explicitly asked for code directly, output clean ready-to-use code.",
  image: "Write a vivid, specific image/video generation prompt describing subject, composition, lighting, mood, visual style, and camera/framing details (no buzzword spam).",
  chat: "Write a clear, natural message/WhatsApp/DM ready to send directly, preserving the speaker's exact intent and tone."
};

const FORMAT_ALIASES = {
  plain: "plain",
  prompt: "prompt",
  detailed: "prompt",
  short: "short",
  concise: "short",
  email: "email",
  code: "code",
  coding: "code",
  image: "image",
  message: "message",
  chat: "message"
};

const OUTPUT_FORMATS = {
  plain: "Clean up speech-recognition typos, filler words, and punctuation so it reads naturally and accurately without adding extra ideas or instructions.",
  prompt: PROMPT_STYLES.detailed,
  short: PROMPT_STYLES.concise,
  email: "Write a polished, ready-to-send email with a crisp Subject line, natural greeting, clear concise body, and polite closing sign-off.",
  code: PROMPT_STYLES.coding,
  image: PROMPT_STYLES.image,
  message: PROMPT_STYLES.chat
};

const TARGET_LANGS = {
  same: "the same language and script as the speaker's input",
  en: "English",
  hi: "Hindi (Devanagari script)",
  hinglish: "Hinglish (natural Hindi written in Roman/English letters)",
  mr: "Marathi (Devanagari script)",
  bn: "Bengali",
  ta: "Tamil",
  te: "Telugu",
  gu: "Gujarati",
  ur: "Urdu",
  es: "Spanish",
  fr: "French",
  de: "German",
  ar: "Arabic",
  ru: "Russian",
  pt: "Portuguese",
  ja: "Japanese",
  ko: "Korean",
  zh: "Simplified Chinese",
  tr: "Turkish",
  id: "Indonesian",
  it: "Italian"
};

function detectScriptLang(text) {
  if (/[\u0900-\u097F]/.test(text)) return "hi"; // Devanagari
  if (/[\u0980-\u09FF]/.test(text)) return "bn"; // Bengali
  if (/[\u0B80-\u0BFF]/.test(text)) return "ta"; // Tamil
  if (/[\u0C00-\u0C7F]/.test(text)) return "te"; // Telugu
  if (/[\u0A80-\u0AFF]/.test(text)) return "gu"; // Gujarati
  if (/[\u0600-\u06FF]/.test(text)) return "ur"; // Arabic / Urdu script
  if (/[\uAC00-\uD7AF\u1100-\u11FF]/.test(text)) return "ko"; // Hangul
  if (/[\u3040-\u30FF]/.test(text)) return "ja"; // Hiragana/Katakana
  if (/[\u4E00-\u9FFF]/.test(text)) return "zh"; // CJK
  if (/[\u0400-\u04FF]/.test(text)) return "ru"; // Cyrillic
  return "autodetect";
}

function normalizeSourceLang(rawSource, text) {
  const clean = String(rawSource || "auto").trim().toLowerCase().split("-")[0];
  if (clean && clean !== "auto" && /^[a-z]{2,3}$/.test(clean)) return clean;
  return detectScriptLang(text);
}

const DEV_VOWELS = {
  "अ": "a", "आ": "aa", "इ": "i", "ई": "ee", "उ": "u", "ऊ": "oo", "ऋ": "ri",
  "ए": "e", "ऐ": "ai", "ओ": "o", "औ": "au", "अं": "an", "अः": "ah", "ऑ": "o"
};
const DEV_MATRAS = {
  "ा": "a", "ि": "i", "ी": "ee", "ु": "u", "ू": "oo", "ृ": "ri",
  "े": "e", "ै": "ai", "ो": "o", "ौ": "au", "ॉ": "o", "ं": "n", "ँ": "n", "ः": "h"
};
const DEV_CONS = {
  "क": "k", "ख": "kh", "ग": "g", "घ": "gh", "ङ": "ng",
  "च": "ch", "छ": "chh", "ज": "j", "झ": "jh", "ञ": "ny",
  "ट": "t", "ठ": "th", "ड": "d", "ढ": "dh", "ण": "n",
  "त": "t", "थ": "th", "द": "d", "ध": "dh", "न": "n",
  "प": "p", "फ": "ph", "ब": "b", "भ": "bh", "म": "m",
  "य": "y", "र": "r", "ल": "l", "व": "v", "श": "sh",
  "ष": "sh", "स": "s", "ह": "h", "ळ": "l",
  "क़": "q", "ख़": "kh", "ग़": "gh", "ज़": "z", "ड़": "r", "ढ़": "rh", "फ़": "f"
};
function devanagariToRoman(input) {
  const chars = [...String(input || "")];
  let out = "";
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const next = chars[i + 1] || "";
    if (ch === "।") { out += "."; continue; }
    if (DEV_VOWELS[ch]) { out += DEV_VOWELS[ch]; continue; }
    if (DEV_MATRAS[ch]) { out += DEV_MATRAS[ch]; continue; }
    if (ch === "्" || ch === "़") continue;
    let c = DEV_CONS[ch];
    if (c && next === "़") {
      const comb = DEV_CONS[ch + next];
      if (comb) { c = comb; i++; }
    }
    if (c) {
      const after = chars[i + 1] || "";
      out += c;
      if (after === "्") { i++; }
      else if (DEV_MATRAS[after]) { /* matra follows */ }
      else if (after && (DEV_CONS[after] || DEV_VOWELS[after])) { out += "a"; }
    } else {
      out += ch;
    }
  }
  return out.replace(/\s+/g, " ").trim();
}

function chunkTextByBytes(text, maxBytes = 420) {
  const clean = String(text || "").trim();
  if (Buffer.byteLength(clean, "utf8") <= maxBytes) return [clean];
  const parts = clean.split(/(?<=[.!?।\n])\s+/);
  const chunks = [];
  let cur = "";
  for (const part of parts) {
    if (!part) continue;
    const candidate = cur ? `${cur} ${part}` : part;
    if (Buffer.byteLength(candidate, "utf8") <= maxBytes) {
      cur = candidate;
    } else {
      if (cur) chunks.push(cur);
      if (Buffer.byteLength(part, "utf8") <= maxBytes) {
        cur = part;
      } else {
        // Split very long unbroken sentences by words
        let wordBuf = "";
        for (const w of part.split(/\s+/)) {
          const next = wordBuf ? `${wordBuf} ${w}` : w;
          if (Buffer.byteLength(next, "utf8") <= maxBytes) wordBuf = next;
          else { if (wordBuf) chunks.push(wordBuf); wordBuf = w; }
        }
        cur = wordBuf;
      }
    }
  }
  if (cur) chunks.push(cur);
  return chunks.length ? chunks : [clean.slice(0, 300)];
}

async function translateSingleChunk(chunk, src, dst) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    const pair = `${src}|${dst}`;
    const url = "https://api.mymemory.translated.net/get?" + new URLSearchParams({ q: chunk, langpair: pair });
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) throw new Error(`Translation HTTP ${res.status}`);
    const data = await res.json();
    const translated = String(data?.responseData?.translatedText || "").trim();
    if (!translated || /^MYMEMORY WARNING|^PLEASE SELECT TWO DISTINCT LANGUAGES/i.test(translated)) {
      throw new Error(translated || "Empty translation");
    }
    return translated;
  } finally {
    clearTimeout(timer);
  }
}

async function translateTextFree(text, sourceLang, targetLang) {
  const clean = String(text || "").trim();
  if (!clean || targetLang === "same") return clean;
  if (targetLang === "hinglish") {
    if (/[\u0900-\u097F]/.test(clean) && !/[A-Za-z]{4,}/.test(clean)) {
      return devanagariToRoman(clean);
    }
    const src = normalizeSourceLang(sourceLang, clean);
    if (src === "hi") return devanagariToRoman(clean);
  }
  const apiTarget = targetLang === "hinglish" ? "hi" : targetLang;
  const src = normalizeSourceLang(sourceLang, clean);
  if (src === apiTarget && targetLang !== "hinglish") return clean;
  const chunks = chunkTextByBytes(clean);
  const out = [];
  for (const ch of chunks) {
    if (src === apiTarget) out.push(ch);
    else out.push(await translateSingleChunk(ch, src, apiTarget));
  }
  const joined = out.join(" ").replace(/\s+/g, " ").trim();
  return targetLang === "hinglish" ? devanagariToRoman(joined) : joined;
}

function tidyText(text) {
  const cleaned = String(text || "").replace(/\s+/g, " ").trim();
  if (!cleaned) return "";
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

function firstSentences(text, count = 2) {
  const parts = String(text || "").split(/(?<=[.!?।])\s+/).filter(Boolean);
  return (parts.length ? parts.slice(0, count).join(" ") : text).trim();
}

function formatConvertedText(translatedText, rawFormat) {
  const body = tidyText(translatedText);
  if (!body) return "";
  const fmt = rawFormat || "plain";
  if (fmt === "plain" || fmt === "message") return body;
  if (fmt === "short") return firstSentences(body, 2);
  if (fmt === "email") {
    const subj = firstSentences(body, 1).replace(/[.!?।]+$/, "").slice(0, 64) || "Quick update";
    return `Subject: ${subj}\n\nHello,\n\n${body}\n\nBest regards,`;
  }
  if (fmt === "code") {
    return `Task: ${body}\n\nRequirements:\n- Keep the code clean, readable, and well-structured.\n- Handle edge cases and errors clearly.\n- Explain how to run or test it briefly.`;
  }
  if (fmt === "image") {
    return `${body}\n\nStyle: ultra-detailed, cinematic lighting, balanced composition, sharp focus, high quality.`;
  }
  // prompt (detailed)
  return `Goal: ${body}\n\nPlease provide a clear, accurate, step-by-step response covering all key details.`;
}

async function convertWithoutApiKey(rawText, { sourceLang, targetLang, format }) {
  const cleanedInput = tidyText(rawText);
  if (targetLang === "same") {
    return formatConvertedText(cleanedInput, format);
  }
  if (format === "plain" || format === "message" || format === "short") {
    const translated = await translateTextFree(cleanedInput, sourceLang, targetLang);
    return formatConvertedText(translated, format);
  }
  // For structured formats (prompt, email, code, image): translate the body directly into targetLang
  // so it never garbles labels or hits rate limits, and localize email/prompt labels cleanly when non-English.
  const translatedBody = await translateTextFree(cleanedInput, sourceLang, targetLang);
  if (targetLang === "en" || targetLang === "hinglish") {
    return formatConvertedText(translatedBody, format);
  }
  const formatted = formatConvertedText(translatedBody, format);
  return formatted;
}

let cachedGemini = { key: "", client: null };
function getGeminiClient() {
  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey) return null;
  if (cachedGemini.client && cachedGemini.key === apiKey) return cachedGemini.client;
  const client = new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { "User-Agent": "aistudio-build" } }
  });
  cachedGemini = { key: apiKey, client };
  return client;
}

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
const transcribeHits = new Map(); // ip -> { count, resetAt }
const promptHits = new Map(); // ip -> { count, resetAt }

function pruneExpired() {
  const now = Date.now();
  for (const [k, s] of sessions) if (s.expiresAt <= now) sessions.delete(k);
  for (const [k, r] of authFails) if (r.resetAt <= now) authFails.delete(k);
  for (const [k, r] of logHits) if (r.resetAt <= now) logHits.delete(k);
  for (const [k, r] of transcribeHits) if (r.resetAt <= now) transcribeHits.delete(k);
  for (const [k, r] of promptHits) if (r.resetAt <= now) promptHits.delete(k);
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

const PUBLIC_DIR = path.join(__dirname, "public");
const PWA_ASSETS = new Map([
  ["/manifest.webmanifest", { file: "manifest.webmanifest", type: "application/manifest+json; charset=utf-8", cache: "public, max-age=3600", gzip: true }],
  ["/sw.js", { file: "sw.js", type: "application/javascript; charset=utf-8", cache: "no-cache", gzip: true, headers: { "Service-Worker-Allowed": "/" } }],
  ["/icon.svg", { file: "icon.svg", type: "image/svg+xml", cache: "public, max-age=86400", gzip: true }],
  ["/pwa-192x192.png", { file: "pwa-192x192.png", type: "image/png", cache: "public, max-age=86400", gzip: false }],
  ["/pwa-512x512.png", { file: "pwa-512x512.png", type: "image/png", cache: "public, max-age=86400", gzip: false }],
  ["/pwa-maskable-512x512.png", { file: "pwa-maskable-512x512.png", type: "image/png", cache: "public, max-age=86400", gzip: false }],
  ["/apple-touch-icon.png", { file: "apple-touch-icon.png", type: "image/png", cache: "public, max-age=86400", gzip: false }]
]);
const assetCache = new Map();

function sendPwaAsset(req, res, spec) {
  try {
    const filePath = path.join(PUBLIC_DIR, spec.file);
    const stat = fs.statSync(filePath);
    let cached = assetCache.get(spec.file);
    if (!cached || cached.mtimeMs !== stat.mtimeMs) {
      const raw = fs.readFileSync(filePath);
      const gz = spec.gzip ? zlib.gzipSync(raw, { level: 6 }) : null;
      cached = { mtimeMs: stat.mtimeMs, raw, gz };
      assetCache.set(spec.file, cached);
    }
    res.status(200);
    res.setHeader("Content-Type", spec.type);
    res.setHeader("Cache-Control", spec.cache);
    if (spec.headers) {
      for (const [k, v] of Object.entries(spec.headers)) res.setHeader(k, v);
    }
    if (spec.gzip) {
      res.setHeader("Vary", "Accept-Encoding");
      if (/\bgzip\b/i.test(req.get("accept-encoding") || "")) {
        res.setHeader("Content-Encoding", "gzip");
        return res.end(cached.gz);
      }
    }
    return res.end(cached.raw);
  } catch (err) {
    logEvent("error", "pwa.asset", { file: spec.file, message: err?.message || "Read failed" });
    return res.status(404).end();
  }
}

export function createApp() {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);

  // Security headers (no X-Frame-Options: DENY so embedded previews continue to render).
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "geolocation=(), microphone=(self), payment=()");
    next();
  });

  app.use("/api/transcribe", express.raw({ type: ["audio/*", "application/octet-stream"], limit: TRANSCRIBE_MAX_BYTES }));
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
      supabaseAnonKey: SUPABASE_ANON_KEY,
      tinyAsrConfigured: Boolean(getTinyAsrEndpoint())
    });
  });

  // Reports whether the optional self-hosted TinyASR/Whisper HTTP bridge is configured
  app.get("/api/transcribe/status", requireOwner, (req, res) => {
    return sendJson(req, res, 200, { configured: Boolean(getTinyAsrEndpoint()), engine: "tinyasr" });
  });

  // Proxies raw audio (16 kHz mono WAV recommended for TinyASR) to the configured TINYASR_API_URL
  app.post("/api/transcribe", requireCsrfHeader, requireOwner, async (req, res) => {
    const endpoint = getTinyAsrEndpoint();
    if (!endpoint) {
      return sendJson(req, res, 503, { error: "TinyASR server bridge is not configured. Use Browser dictation or set TINYASR_API_URL." });
    }
    const ip = clientKey(req);
    const rate = checkRate(transcribeHits, ip, TRANSCRIBE_RATE_MAX, TRANSCRIBE_RATE_WINDOW_MS);
    if (rate.limited) {
      res.setHeader("Retry-After", String(rate.retryAfter));
      return sendJson(req, res, 429, { error: "Too many voice requests. Wait a moment and try again." });
    }
    recordHit(transcribeHits, ip, TRANSCRIBE_RATE_WINDOW_MS);

    if (!Buffer.isBuffer(req.body) || req.body.length < 44) {
      return sendJson(req, res, 400, { error: "Audio clip is empty or invalid." });
    }
    const contentType = String(req.get("content-type") || "audio/wav").split(";")[0].trim().toLowerCase();
    if (!/^audio\/[a-z0-9.+-]+$/.test(contentType) && contentType !== "application/octet-stream") {
      return sendJson(req, res, 415, { error: "Unsupported audio content type." });
    }
    const rawLang = String(req.get("x-syncpad-lang") || "auto").trim();
    const lang = rawLang === "auto" || /^[a-z]{2,3}(-[A-Za-z0-9]{2,4})?$/.test(rawLang) ? rawLang : "auto";
    const apiKey = (process.env.TINYASR_API_KEY || TINYASR_API_KEY).trim();

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TINYASR_TIMEOUT_MS);
    try {
      const form = new FormData();
      const ext = contentType.includes("wav") ? "wav" : contentType.includes("ogg") ? "ogg" : contentType.includes("mp4") ? "m4a" : "webm";
      form.append("file", new Blob([req.body], { type: contentType }), `voice.${ext}`);
      form.append("audio", new Blob([req.body], { type: contentType }), `voice.${ext}`);
      if (lang !== "auto") form.append("language", lang);

      const headers = {};
      if (apiKey) headers["Authorization"] = `Bearer ${apiKey}`;

      const upstream = await fetch(endpoint, {
        method: "POST",
        headers,
        body: form,
        signal: controller.signal
      });
      const rawText = await upstream.text();
      if (!upstream.ok) {
        logEvent("warn", "transcribe.upstream", { status: upstream.status, role: req.session.role });
        return sendJson(req, res, 502, { error: `Speech server returned HTTP ${upstream.status}. Try again.` });
      }
      let data = null;
      try { data = JSON.parse(rawText); } catch {}
      const text = typeof data?.text === "string"
        ? data.text.trim()
        : typeof data?.transcript === "string"
          ? data.transcript.trim()
          : (typeof rawText === "string" && !data ? rawText.trim() : "");
      const detectedLang = typeof data?.language === "string" ? data.language.slice(0, 16) : lang;
      return sendJson(req, res, 200, { text: text.slice(0, 20000), language: detectedLang, engine: "tinyasr" });
    } catch (err) {
      const timedOut = err?.name === "AbortError";
      logEvent("error", "transcribe.proxy", { timedOut, message: err?.message || "Upstream error", role: req.session.role });
      return sendJson(req, res, timedOut ? 504 : 502, {
        error: timedOut ? "Speech server timed out. Try a shorter clip." : "Could not reach TinyASR server."
      });
    } finally {
      clearTimeout(timer);
    }
  });

  // Converts spoken/typed input in any language (Hindi, Hinglish, etc.) into a clean English prompt via Gemini.
  app.post("/api/prompt", requireCsrfHeader, requireOwner, async (req, res) => {
    const ip = clientKey(req);
    const rate = checkRate(promptHits, ip, PROMPT_RATE_MAX, PROMPT_RATE_WINDOW_MS);
    if (rate.limited) {
      res.setHeader("Retry-After", String(rate.retryAfter));
      return sendJson(req, res, 429, { error: "Too many prompt requests. Wait a moment and try again." });
    }
    recordHit(promptHits, ip, PROMPT_RATE_WINDOW_MS);

    const rawText = typeof req.body?.text === "string" ? req.body.text.trim() : "";
    if (!rawText) {
      return sendJson(req, res, 400, { error: "Speak or type something first." });
    }
    if (rawText.length > PROMPT_MAX_CHARS) {
      return sendJson(req, res, 400, { error: `Text is too long (max ${PROMPT_MAX_CHARS} characters).` });
    }
    const rawFormat = typeof req.body?.format === "string" ? req.body.format.trim().toLowerCase() : "";
    const rawStyle = typeof req.body?.style === "string" ? req.body.style.trim().toLowerCase() : "";
    const format = FORMAT_ALIASES[rawFormat] || FORMAT_ALIASES[rawStyle] || "prompt";
    const style = Object.hasOwn(PROMPT_STYLES, rawStyle) ? rawStyle : (format === "short" ? "concise" : format === "code" ? "coding" : format === "message" ? "chat" : format === "image" ? "image" : "detailed");
    const rawTarget = typeof req.body?.targetLang === "string" ? req.body.targetLang.trim().toLowerCase() : "en";
    const targetLang = Object.hasOwn(TARGET_LANGS, rawTarget) ? rawTarget : "en";
    const targetDesc = TARGET_LANGS[targetLang];
    const rawSource = typeof req.body?.sourceLang === "string" ? req.body.sourceLang.trim().toLowerCase() : "auto";
    const sourceLang = rawSource === "auto" || /^[a-z]{2,3}(-[a-z0-9]{2,4})?$/.test(rawSource) ? rawSource : "auto";

    const ai = getGeminiClient();
    if (ai) {
      const systemInstruction = [
        "You are an expert multilingual speech-to-text editor, translator, and prompt engineer.",
        "The user may speak or write in Hindi, Hinglish, Marathi, Urdu, Bengali, Tamil, Telugu, Gujarati, Spanish, Arabic, English, or any mixed language, often with voice-recognition typos or filler words.",
        `Understand the exact intent and write the final output strictly in ${targetDesc}.`,
        OUTPUT_FORMATS[format],
        "Output ONLY the final ready-to-use text itself — no intro, no meta-commentary, no surrounding quotes, and no label like 'Prompt:' or 'Output:'."
      ].join(" ");

      let timer = 0;
      try {
        const work = ai.interactions.create({
          model: "gemini-helium",
          input: rawText,
          system_instruction: systemInstruction,
          generation_config: { thinking_level: "low" },
          store: false
        });
        const timeoutPromise = new Promise((_, reject) => {
          timer = setTimeout(() => {
            const e = new Error("Prompt generation timed out");
            e.name = "AbortError";
            reject(e);
          }, PROMPT_TIMEOUT_MS);
        });
        const interaction = await Promise.race([work, timeoutPromise]);
        const prompt = (interaction?.output_text || "").trim();
        if (prompt) {
          return sendJson(req, res, 200, { prompt, style, format, targetLang, engine: "ai" });
        }
      } catch (err) {
        logEvent("warn", "prompt.gemini_fallback", { message: err?.message || "Falling back to built-in converter", role: req.session.role });
      } finally {
        clearTimeout(timer);
      }
    }

    // Zero-key built-in conversion engine (no API key required!)
    try {
      const out = await convertWithoutApiKey(rawText, { sourceLang, targetLang, format });
      return sendJson(req, res, 200, { prompt: out, style, format, targetLang, engine: "builtin" });
    } catch (err) {
      const timedOut = err?.name === "AbortError";
      logEvent("error", "prompt.builtin", { timedOut, message: err?.message || "Conversion error", role: req.session.role });
      return sendJson(req, res, timedOut ? 504 : 502, {
        error: timedOut ? "Translation timed out. Check your internet and try again." : "Could not translate right now. Try again."
      });
    }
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

  app.get([...PWA_ASSETS.keys()], (req, res) => {
    const spec = PWA_ASSETS.get(req.path);
    if (!spec) return res.status(404).end();
    return sendPwaAsset(req, res, spec);
  });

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
