import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, createHash } from "node:crypto";
import worker from "../src/index.js";

const SECRET = "test-webhook-secret";
const env = { STRIPE_WEBHOOK_SECRET: SECRET };

const sha256 = (s) => createHash("sha256").update(s).digest("hex");

// Mirror of the worker's canonicalStringify (sorted keys, no spaces).
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}

async function call(method, path, { body, headers } = {}) {
  const init = { method, headers: { ...(headers || {}) } };
  if (body !== undefined) {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
    if (!init.headers["content-type"]) init.headers["content-type"] = "application/json";
  }
  return worker.fetch(new Request("https://vault.example.com" + path, init), env);
}

test("standard: schema, verdict vocabulary, and the three paid tiers", async () => {
  const r = await call("GET", "/api/v1/standard");
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.schema, "ovrs.receipt.v0.1");
  assert.deepEqual(j.verdicts, ["PASS", "HOLD", "FAIL", "UNKNOWN"]);
  assert.equal(j.pricing.lab_vault.price_usd, 19);
  assert.equal(j.pricing.grant_pack.price_usd, 149);
  assert.equal(j.pricing.credit_pack.price_usd, 15);
});

test("badge: returns an SVG containing the receipt hash", async () => {
  const r = await call("GET", "/badge/" + "a".repeat(64) + ".svg");
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-type"), /image\/svg\+xml/);
  const svg = await r.text();
  assert.match(svg, /OVRS RECEIPT/);
  assert.match(svg, /a{12}/); // first 12 hex chars
});

test("seal: accepts well-formed receipt, rejects tampered hash and missing fields", async () => {
  const body = { verdict: "PASS", finding_class: "TEST", conjecture_id: "x" };
  const goodHash = sha256(canonical(body));

  let r = await call("POST", "/api/v1/receipts/seal", { body: { body, receipt_hash: goodHash } });
  assert.equal(r.status, 200);
  let j = await r.json();
  assert.equal(j.receipt_hash, goodHash);
  assert.equal(j.credit_refunded, false);

  r = await call("POST", "/api/v1/receipts/seal", { body: { body, receipt_hash: "0".repeat(64) } });
  assert.equal(r.status, 422);
  assert.equal((await r.json()).error, "PAYLOAD_HASH_MISMATCH");

  r = await call("POST", "/api/v1/receipts/seal", { body: { body } });
  assert.equal(r.status, 400);
});

test("stripe webhook: rejects bad signature (401), accepts good signature for non-billing event", async () => {
  const payload = JSON.stringify({ type: "ping" });

  const bad = await call("POST", "/api/v1/stripe/webhook", {
    body: payload,
    headers: { "stripe-signature": "t=1,v1=deadbeef" },
  });
  assert.equal(bad.status, 401);
  assert.equal((await bad.json()).error, "INVALID_STRIPE_SIGNATURE");

  const t = Math.floor(Date.now() / 1000);
  const mac = createHmac("sha256", SECRET).update(`${t}.${payload}`).digest("hex");
  const good = await call("POST", "/api/v1/stripe/webhook", {
    body: payload,
    headers: { "stripe-signature": `t=${t},v1=${mac}` },
  });
  assert.equal(good.status, 200);
  assert.equal((await good.json()).received, true);
});
