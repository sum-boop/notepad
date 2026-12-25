import assert from "node:assert/strict";
import crypto from "node:crypto";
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
});
