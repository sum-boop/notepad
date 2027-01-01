import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { after, before, describe, it } from "node:test";
import zlib from "node:zlib";

// Configure deterministic scrypt test credentials before dynamically importing server.js.
const TEST_PASS = "test-pass-12345";
const TEST_SALT = crypto.randomBytes(16).toString("hex");
const TEST_SCRYPT = `${TEST_SALT}:${crypto.scryptSync(TEST_PASS, TEST_SALT, 64).toString("hex")}`;
process.env.SYNCPAD_PASSWORD_SCRYPT = TEST_SCRYPT;
process.env.SUPABASE_URL = "https://example.supabase.co";
process.env.SUPABASE_ANON_KEY = "sb_publishable_test_only";

const { createApp } = await import("../server.js");

let server;
let baseUrl;

before(async () => {
  const app = createApp();
  server = await new Promise(resolve => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  await new Promise(resolve => server.close(resolve));
});

const apiHeaders = (extra = {}) => ({
  "Content-Type": "application/json",
  "X-SyncPad-Client": "1",
  ...extra
});

describe("SyncPad server production checks", () => {
  it("serves gzip-compressed index.html with security headers and no leaked secrets", async () => {
    const res = await fetch(`${baseUrl}/`, { headers: { "Accept-Encoding": "gzip" } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-encoding"), "gzip");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("referrer-policy"), "no-referrer");
    assert.equal(res.headers.get("x-powered-by"), null);

    // Node fetch auto-decompresses gzip bodies when reading text/arrayBuffer.
    const html = await res.text();
    assert.ok(html.includes("<title>SyncPad by Sumit</title>"));
    assert.ok(!html.includes("sb_publishable_"), "Supabase anon key must not be in HTML");
    assert.ok(!html.includes("7c4b6d7a0a17e6ece0ab19256e9dbf7b23b53570b1d0cfffbe9d998eee29a9e1"), "Password hash must not be in HTML");
    assert.ok(zlib.gzipSync(html).length < Buffer.byteLength(html));
  });

  it("never exposes server.js or package.json directly", async () => {
    for (const p of ["/server.js", "/package.json", "/.env.example"]) {
      const res = await fetch(`${baseUrl}${p}`);
      const text = await res.text();
      assert.equal(res.status, 200);
      assert.ok(text.includes("<!doctype html>"), `${p} should fall back to index.html`);
    }
  });

  it("enforces server-side RBAC on /api/auth/session and /api/config", async () => {
    const sRes = await fetch(`${baseUrl}/api/auth/session`);
    assert.equal(sRes.status, 401);
    const cRes = await fetch(`${baseUrl}/api/config`);
    assert.equal(cRes.status, 401);
  });

  it("rejects unlock without CSRF header and with wrong password", async () => {
    const noCsrf = await fetch(`${baseUrl}/api/auth/unlock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: TEST_PASS })
    });
    assert.equal(noCsrf.status, 403);

    const wrong = await fetch(`${baseUrl}/api/auth/unlock`, {
      method: "POST",
      headers: apiHeaders({ "X-Forwarded-For": "10.0.0.1" }),
      body: JSON.stringify({ password: "wrong-password" })
    });
    assert.equal(wrong.status, 401);
  });

  it("unlocks with valid password, sets HttpOnly cookie, grants owner config, and locks cleanly", async () => {
    const unlock = await fetch(`${baseUrl}/api/auth/unlock`, {
      method: "POST",
      headers: apiHeaders({ "X-Forwarded-For": "10.0.0.2" }),
      body: JSON.stringify({ password: TEST_PASS, remember: true })
    });
    assert.equal(unlock.status, 200);
    const setCookie = unlock.headers.get("set-cookie") || "";
    assert.ok(setCookie.includes("HttpOnly"), "Cookie must be HttpOnly");
    assert.ok(setCookie.includes("SameSite="), "Cookie must include SameSite");
    const cookie = setCookie.split(";")[0];

    const body = await unlock.json();
    assert.equal(body.role, "owner");
    assert.equal(body.config.supabaseUrl, "https://example.supabase.co");

    const session = await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: cookie } });
    assert.equal(session.status, 200);
    assert.equal((await session.json()).role, "owner");

    const cfg = await fetch(`${baseUrl}/api/config`, { headers: { Cookie: cookie } });
    assert.equal(cfg.status, 200);
    assert.equal((await cfg.json()).supabaseAnonKey, "sb_publishable_test_only");

    const lock = await fetch(`${baseUrl}/api/auth/lock`, {
      method: "POST",
      headers: apiHeaders({ Cookie: cookie })
    });
    assert.equal(lock.status, 200);

    const afterLock = await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: cookie } });
    assert.equal(afterLock.status, 401);
  });

  it("rate-limits repeated failed unlock attempts with 429", async () => {
    let lastStatus = 0;
    for (let i = 0; i < 11; i++) {
      const r = await fetch(`${baseUrl}/api/auth/unlock`, {
        method: "POST",
        headers: apiHeaders({ "X-Forwarded-For": "10.0.0.99" }),
        body: JSON.stringify({ password: "bad" })
      });
      lastStatus = r.status;
    }
    assert.equal(lastStatus, 429);
  });

  it("validates structured error logs on /api/log", async () => {
    const bad = await fetch(`${baseUrl}/api/log`, {
      method: "POST",
      headers: apiHeaders(),
      body: JSON.stringify({ invalid: true })
    });
    assert.equal(bad.status, 400);

    const ok = await fetch(`${baseUrl}/api/log`, {
      method: "POST",
      headers: apiHeaders(),
      body: JSON.stringify({ where: "client.test", action: "pull", message: "Simulated timeout", code: "ABORT" })
    });
    assert.equal(ok.status, 202);
  });

  it("allows same-origin microphone permission in Permissions-Policy", async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get("permissions-policy") || "", /microphone=\(self\)/);
  });

  it("protects /api/transcribe routes and proxies audio to TINYASR_API_URL when configured", async () => {
    const unauthStatus = await fetch(`${baseUrl}/api/transcribe/status`);
    assert.equal(unauthStatus.status, 401);

    const noCsrf = await fetch(`${baseUrl}/api/transcribe`, {
      method: "POST",
      headers: { "Content-Type": "audio/wav" },
      body: Buffer.alloc(64, 1)
    });
    assert.equal(noCsrf.status, 403);

    const unauthPost = await fetch(`${baseUrl}/api/transcribe`, {
      method: "POST",
      headers: { "Content-Type": "audio/wav", "X-SyncPad-Client": "1" },
      body: Buffer.alloc(64, 1)
    });
    assert.equal(unauthPost.status, 401);

    const unlock = await fetch(`${baseUrl}/api/auth/unlock`, {
      method: "POST",
      headers: apiHeaders({ "X-Forwarded-For": "10.0.0.7" }),
      body: JSON.stringify({ password: TEST_PASS })
    });
    assert.equal(unlock.status, 200);
    const cookie = (unlock.headers.get("set-cookie") || "").split(";")[0];

    const stOff = await fetch(`${baseUrl}/api/transcribe/status`, { headers: { Cookie: cookie } });
    assert.equal(stOff.status, 200);
    assert.equal((await stOff.json()).configured, false);

    const disabledPost = await fetch(`${baseUrl}/api/transcribe`, {
      method: "POST",
      headers: { "Content-Type": "audio/wav", "X-SyncPad-Client": "1", Cookie: cookie },
      body: Buffer.alloc(64, 1)
    });
    assert.equal(disabledPost.status, 503);

    // Spin up a local stub TinyASR HTTP server and verify forwarding + auth header + empty-audio check.
    let sawAuth = "";
    const stub = http.createServer((req, res) => {
      sawAuth = req.headers.authorization || "";
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ text: "Namaste SyncPad", language: "hi" }));
      });
    });
    await new Promise(resolve => stub.listen(0, "127.0.0.1", resolve));
    const stubPort = stub.address().port;
    process.env.TINYASR_API_URL = `http://127.0.0.1:${stubPort}/transcribe`;
    process.env.TINYASR_API_KEY = "unit-test-token";
    try {
      const stOn = await fetch(`${baseUrl}/api/transcribe/status`, { headers: { Cookie: cookie } });
      assert.equal((await stOn.json()).configured, true);

      const tooSmall = await fetch(`${baseUrl}/api/transcribe`, {
        method: "POST",
        headers: { "Content-Type": "audio/wav", "X-SyncPad-Client": "1", Cookie: cookie },
        body: Buffer.alloc(10, 1)
      });
      assert.equal(tooSmall.status, 400);

      const proxied = await fetch(`${baseUrl}/api/transcribe`, {
        method: "POST",
        headers: { "Content-Type": "audio/wav", "X-SyncPad-Client": "1", "X-SyncPad-Lang": "hi", Cookie: cookie },
        body: Buffer.alloc(128, 2)
      });
      assert.equal(proxied.status, 200);
      assert.equal(sawAuth, "Bearer unit-test-token");
      assert.deepEqual(await proxied.json(), { text: "Namaste SyncPad", language: "hi", engine: "tinyasr" });
    } finally {
      delete process.env.TINYASR_API_URL;
      delete process.env.TINYASR_API_KEY;
      await new Promise(resolve => stub.close(resolve));
    }
  });

  it("protects /api/prompt with CSRF, RBAC, input validation, and clear missing-key error", async () => {
    const noCsrf = await fetch(`${baseUrl}/api/prompt`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "ek photo banao" })
    });
    assert.equal(noCsrf.status, 403);

    const unauth = await fetch(`${baseUrl}/api/prompt`, {
      method: "POST",
      headers: apiHeaders(),
      body: JSON.stringify({ text: "ek photo banao" })
    });
    assert.equal(unauth.status, 401);

    const unlock = await fetch(`${baseUrl}/api/auth/unlock`, {
      method: "POST",
      headers: apiHeaders({ "X-Forwarded-For": "10.0.0.8" }),
      body: JSON.stringify({ password: TEST_PASS })
    });
    assert.equal(unlock.status, 200);
    const cookie = (unlock.headers.get("set-cookie") || "").split(";")[0];

    const empty = await fetch(`${baseUrl}/api/prompt`, {
      method: "POST",
      headers: apiHeaders({ Cookie: cookie }),
      body: JSON.stringify({ text: "   " })
    });
    assert.equal(empty.status, 400);

    const tooLong = await fetch(`${baseUrl}/api/prompt`, {
      method: "POST",
      headers: apiHeaders({ Cookie: cookie }),
      body: JSON.stringify({ text: "a".repeat(8005) })
    });
    assert.equal(tooLong.status, 400);

    const prevKey = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    try {
      const emailRes = await fetch(`${baseUrl}/api/prompt`, {
        method: "POST",
        headers: apiHeaders({ Cookie: cookie }),
        body: JSON.stringify({ text: "kal main office nahi aa paunga", format: "email", targetLang: "same" })
      });
      assert.equal(emailRes.status, 200);
      const emailBody = await emailRes.json();
      assert.equal(emailBody.engine, "builtin");
      assert.match(emailBody.prompt || "", /^Subject:/);

      const codeRes = await fetch(`${baseUrl}/api/prompt`, {
        method: "POST",
        headers: apiHeaders({ Cookie: cookie }),
        body: JSON.stringify({ text: "build a login form", format: "code", targetLang: "same" })
      });
      assert.equal(codeRes.status, 200);
      const codeBody = await codeRes.json();
      assert.match(codeBody.prompt || "", /Task:/);
    } finally {
      if (prevKey !== undefined) process.env.GEMINI_API_KEY = prevKey;
    }
  });

  it("serves valid PWA manifest, service worker, PNG icons, and install UI hooks", async () => {
    const html = await (await fetch(`${baseUrl}/`)).text();
    assert.ok(html.includes('href="/manifest.webmanifest"'), "HTML must link manifest");
    assert.ok(html.includes('href="/apple-touch-icon.png"'), "HTML must link apple-touch-icon");
    assert.ok(html.includes('id="installBtn"'), "HTML must include in-app install button");
    assert.ok(html.includes('serviceWorker.register("/sw.js"'), "HTML must register service worker");
    assert.ok(html.includes('id="voiceTargetLang"'), "HTML must include output language selector");
    assert.ok(html.includes('id="voiceFormats"'), "HTML must include output format chips");
    assert.ok(html.includes('id="voicePause"'), "HTML must include Pause/Resume button");
    assert.ok(html.includes('data-format="email"'), "HTML must include Email format chip");
    assert.ok(html.includes('data-format="code"'), "HTML must include Code format chip");

    const mRes = await fetch(`${baseUrl}/manifest.webmanifest`);
    assert.equal(mRes.status, 200);
    assert.match(mRes.headers.get("content-type") || "", /manifest\+json/);
    const manifest = await mRes.json();
    assert.equal(manifest.display, "standalone");
    assert.ok(manifest.short_name && manifest.short_name.length <= 12);
    assert.ok(manifest.icons.some(i => i.purpose === "any" && i.sizes === "192x192"));
    assert.ok(manifest.icons.some(i => i.purpose === "any" && i.sizes === "512x512"));
    assert.ok(manifest.icons.some(i => i.purpose === "maskable" && i.sizes === "512x512"));

    const swRes = await fetch(`${baseUrl}/sw.js`);
    assert.equal(swRes.status, 200);
    assert.equal(swRes.headers.get("service-worker-allowed"), "/");
    assert.equal(swRes.headers.get("cache-control"), "no-cache");

    const svgRes = await fetch(`${baseUrl}/icon.svg`);
    assert.equal(svgRes.status, 200);
    assert.match(svgRes.headers.get("content-type") || "", /image\/svg\+xml/);

    for (const [iconPath, w, h] of [
      ["/pwa-192x192.png", 192, 192],
      ["/pwa-512x512.png", 512, 512],
      ["/pwa-maskable-512x512.png", 512, 512],
      ["/apple-touch-icon.png", 180, 180]
    ]) {
      const iRes = await fetch(`${baseUrl}${iconPath}`);
      assert.equal(iRes.status, 200, `${iconPath} should return 200`);
      assert.match(iRes.headers.get("content-type") || "", /image\/png/);
      const buf = Buffer.from(await iRes.arrayBuffer());
      assert.equal(buf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", `${iconPath} must be valid PNG`);
      assert.equal(buf.readUInt32BE(16), w, `${iconPath} width`);
      assert.equal(buf.readUInt32BE(20), h, `${iconPath} height`);
    }
  });
});

