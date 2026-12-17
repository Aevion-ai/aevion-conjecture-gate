/**
 * Aevion Conjecture Vault & Two-Ontology Context Graph — Zero-Employee Cloudflare Worker
 */
const PRICING_TIERS = {
  oss_local: { price_usd: 0, billing: "forever", description: "Apache-2.0 CLI + MCP server + via-align wrapper" },
  lab_vault: { price_usd: 19, billing: "monthly", p_card_friendly: true, description: "Hosted tamper-evident receipt vault + public verification badges" },
  grant_pack: { price_usd: 149, billing: "one_time", p_card_friendly: true, description: "Full 6-month Claude Conjectures grant verification & null-result archive" },
  credit_pack: { price_usd: 15, billing: "prepaid_non_expiring", auto_refund_on_unknown: true, description: "Pay-per-verified-run credits; UNKNOWN/tool errors auto-refunded" },
};

const CONTEXT_GRAPH = {
  schema: "aevion.context_graph.v0.1",
  organization: { name: "Aevion LLC", cage: "15NV7", uei: "JFCXAGHB3QM6" },
  business_ontology: {
    products: ["aevion-conjecture-gate", "aevion-conjecture-vault", "aevion-receipt-gate"],
    competitions: [
      { slug: "novartis-breastcancer", reward_usd: 50000, deadline: "2027-03-18", status: "ENTERED" },
      { name: "Codegeist 2026", deadline: "2026-12-22", status: "ACTIVE" },
    ],
    grants: [
      { id: "DON27BZ02-NV010", deadline: "2027-01-06", gate: "74/74 PASS (HOLD_PENDING_OWNER_CONFIRMATIONS)" },
      { id: "USSF-RMF-ATO", deadline: "2027-01-15", status: "ACTIVE" },
    ],
  },
  coordination_ontology: {
    owner: "Scott Leishman",
    decisions: [
      "Zero-employee open-core + Claude Code Marketplace MCP distribution + university P-card pricing (<$500)",
      "Sell signed pre-flight & 6-month null-result receipts to 270 Claude Conjectures labs",
    ],
    commitments: [
      { id: "cmt:stripe-webhook-live", due: "2026-12-20", status: "OPEN" },
      { id: "cmt:novartis-baseline-cv", due: "2026-12-24", status: "IN_PROGRESS" },
      { id: "cmt:nv010-signoff", due: "2027-01-04", status: "HOLD" },
    ],
  },
};

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function canonicalStringify(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalStringify).join(",") + "]";
  const keys = Object.keys(val).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalStringify(val[k])).join(",") + "}";
}

async function verifyStripeSignature(payload, sigHeader, secret) {
  if (!sigHeader || !secret) return false;
  const parts = Object.fromEntries(sigHeader.split(",").map((kv) => kv.split("=")));
  if (!parts.t || !parts.v1) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${parts.t}.${payload}`));
  const expected = [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return expected === parts.v1;
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "access-control-allow-origin": "*" },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/v1/standard" && request.method === "GET") {
      return jsonResponse({
        schema: "ovrs.receipt.v0.1",
        organization: "Aevion LLC",
        cage: "15NV7",
        uei: "JFCXAGHB3QM6",
        verdicts: ["PASS", "HOLD", "FAIL", "UNKNOWN"],
        pricing: PRICING_TIERS,
      });
    }

    if (url.pathname === "/api/v1/ontology" && request.method === "GET") {
      return jsonResponse(CONTEXT_GRAPH);
    }

    if (url.pathname === "/api/v1/receipts/seal" && request.method === "POST") {
      let rec;
      try {
        rec = await request.json();
      } catch {
        return jsonResponse({ verdict: "UNKNOWN", error: "INVALID_JSON", credit_refunded: true }, 400);
      }
      if (!rec?.body || !rec?.receipt_hash) {
        return jsonResponse({ verdict: "UNKNOWN", error: "MISSING_BODY_OR_HASH", credit_refunded: true }, 400);
      }
      const recomputed = await sha256Hex(canonicalStringify(rec.body));
      if (recomputed !== rec.receipt_hash) {
        return jsonResponse({ verdict: "FAIL", error: "PAYLOAD_HASH_MISMATCH", credit_refunded: false }, 422);
      }
      if (env.RECEIPT_VAULT) {
        await env.RECEIPT_VAULT.put(`receipt:${rec.receipt_hash}`, JSON.stringify(rec));
      }
      return jsonResponse({
        verdict: rec.body.verdict,
        finding_class: rec.body.finding_class,
        receipt_hash: rec.receipt_hash,
        verify_url: `${url.origin}/api/v1/receipts/${rec.receipt_hash}`,
        badge_url: `${url.origin}/badge/${rec.receipt_hash}.svg`,
        credit_refunded: rec.body.verdict === "UNKNOWN",
      });
    }

    if (url.pathname.startsWith("/badge/") && url.pathname.endsWith(".svg")) {
      const hash = url.pathname.slice(7, -4).replace(/[^a-f0-9]/gi, "").slice(0, 12);
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="240" height="20"><rect width="120" height="20" fill="#1e293b"/><rect x="120" width="120" height="20" fill="#0f766e"/><text x="60" y="14" fill="#fff" font-family="monospace" font-size="11" text-anchor="middle">OVRS RECEIPT</text><text x="180" y="14" fill="#fff" font-family="monospace" font-size="11" text-anchor="middle">${hash || "UNVERIFIED"}</text></svg>`;
      return new Response(svg, { headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=3600" } });
    }

    if (url.pathname === "/api/v1/stripe/webhook" && request.method === "POST") {
      const raw = await request.text();
      const ok = await verifyStripeSignature(raw, request.headers.get("stripe-signature"), env.STRIPE_WEBHOOK_SECRET);
      if (!ok) return jsonResponse({ error: "INVALID_STRIPE_SIGNATURE" }, 401);
      const evt = JSON.parse(raw);
      if (evt.type === "checkout.session.completed") {
        const customerEmail = evt.data?.object?.customer_details?.email || "unknown";
        const apiKey = "aev_" + (await sha256Hex(`${evt.id}:${customerEmail}:${Date.now()}`)).slice(0, 32);
        if (env.RECEIPT_VAULT) {
          await env.RECEIPT_VAULT.put(`apikey:${apiKey}`, JSON.stringify({ email: customerEmail, session: evt.id, active: true }));
        }
        return jsonResponse({ provisioned: true, email: customerEmail });
      }
      return jsonResponse({ received: true, type: evt.type });
    }

    return jsonResponse({ error: "NOT_FOUND" }, 404);
  },
};
