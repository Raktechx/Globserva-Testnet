// Globserva backend (Netlify Function). PI_API_KEY must be set in Netlify env, never in code.
//
// Security design notes (Testnet hardening, 31 Dec 2026):
// - CORS: only allowlisted app origins are reflected; other origins get no ACAO header.
// - Rate limit: in-memory per-IP/per-route stub below. Serverless instances are
//   ephemeral and not shared, so this only slows abuse on a warm instance.
//   Production (Mainnet/Cloudflare) MUST use a durable limiter (e.g. Cloudflare
//   rate-limiting rules / D1 counters) keyed by IP + Pi user id.
// - Payment amount verification: the amount is NEVER trusted from the client.
//   Before approving, the server fetches the payment from Pi Platform API and
//   compares its amount with the server-side expected amount:
//     * Premium: fixed server-side price (0.1 Pi) — enforced now.
//     * Orders: expected amount must come from the server-side order record
//       (quote + 1% fee, min 0.001, cap 0.1) once the database is connected.
//       Until then expectedAmountFor() returns null for orders and approval
//       only checks the Pi-side payment exists with a positive amount.
//       Do NOT accept an "expectedAmount" field from the client as truth.
const ALLOWED_ORIGINS = [
  "https://globserva-testnet.pages.dev",
  "https://globserva8074.pinet.com",
  "https://globserva-testnet.netlify.app",
];
const json = (s, b, origin) => ({
  statusCode: s,
  headers: {
    "Content-Type": "application/json",
    ...(ALLOWED_ORIGINS.includes(origin) ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" } : {}),
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
    "Access-Control-Allow-Methods": "POST,OPTIONS",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  },
  body: JSON.stringify(b),
});

// --- Rate-limit stub (see design note above) ---
const RATE_WINDOW_MS = 60_000;
const RATE_LIMITS = { "/payments/approve": 10, "/payments/complete": 10, "/orders": 20, "/agents": 10, "/verify": 30 };
const rateBuckets = new Map(); // key: ip|path -> {count, resetAt}
function rateLimited(ip, path) {
  const limit = RATE_LIMITS[path] ?? 30;
  const now = Date.now();
  const key = ip + "|" + path;
  let bucket = rateBuckets.get(key);
  if (!bucket || now >= bucket.resetAt) {
    bucket = { count: 0, resetAt: now + RATE_WINDOW_MS };
    rateBuckets.set(key, bucket);
    if (rateBuckets.size > 5000) { // opportunistic cleanup of expired buckets
      for (const [k, v] of rateBuckets) if (now >= v.resetAt) rateBuckets.delete(k);
    }
  }
  bucket.count += 1;
  return bucket.count > limit;
}
function clientIp(event) {
  const h = event.headers || {};
  return String(h["x-forwarded-for"] || h["client-ip"] || "unknown").split(",")[0].trim().slice(0, 64);
}

// --- Pi Platform API helper (server key from env only) ---
async function pi(path, opts = {}) {
  const key = process.env.PI_API_KEY || process.env.APIKEYPI;
  if (!key) return { ok: false, error: "PI_API_KEY not set in Netlify environment" };
  const r = await fetch("https://api.minepi.com/v2" + path, {
    ...opts,
    headers: { Authorization: "Key " + key, "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  const t = await r.text();
  let d;
  try { d = JSON.parse(t); } catch { d = { raw: t }; }
  return { ok: r.ok, status: r.status, data: d };
}

// --- Server-side payment amount verification (see design note above) ---
const PREMIUM_PRICE_PI = 0.1; // server-side truth; keep in sync with Pi Portal subscription
function expectedAmountFor(payment) {
  const meta = (payment && payment.metadata) || {};
  if (meta.feature === "premium") return PREMIUM_PRICE_PI;
  // TODO(database): if (meta.orderId) return lookupOrderTotalPi(meta.orderId);
  //   = accepted quote + min(0.1, max(0.001, quote * 0.01)), Premium fee waived.
  return null; // unknown until order records are server-side; do not trust client
}
function verifyPaymentAmount(payment) {
  const amount = Number(payment && payment.amount);
  if (!Number.isFinite(amount) || amount <= 0) return { ok: false, error: "invalid_amount" };
  const expected = expectedAmountFor(payment);
  if (expected !== null && Math.abs(amount - expected) > 1e-9) {
    return { ok: false, error: "amount_mismatch", expected, got: amount };
  }
  return { ok: true, amount, expected };
}
const validId = (v) => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const cleanText = (v, max) => String(v ?? "").trim().slice(0, max);

exports.handler = async (event) => {
  const origin = (event.headers && (event.headers.origin || event.headers.Origin)) || "";
  if (event.httpMethod === "OPTIONS") return json(200, { ok: true }, origin);
  if (event.httpMethod !== "POST") return json(405, { ok: false }, origin);
  if ((event.body || "").length > 10_000) return json(413, { ok: false, error: "body_too_large" }, origin);
  let body = {};
  try { body = JSON.parse(event.body || "{}"); } catch { return json(400, { ok: false, error: "invalid_json" }, origin); }
  const path = event.path.replace("/.netlify/functions/api", "").replace("/api", "");
  if (rateLimited(clientIp(event), path)) return json(429, { ok: false, error: "rate_limited" }, origin);

  if (path === "/verify") {
    const auth = event.headers.authorization || "";
    if (!auth.startsWith("Bearer ")) return json(200, { ok: false, error: "missing token" }, origin);
    const r = await fetch("https://api.minepi.com/v2/me", { headers: { Authorization: auth } });
    return json(200, { ok: r.ok }, origin);
  }

  if (path === "/payments/approve") {
    if (!validId(body.paymentId)) return json(400, { ok: false, error: "invalid_payment_id" }, origin);
    // Fetch the payment server-side and verify amount BEFORE approving.
    const found = await pi(`/payments/${encodeURIComponent(body.paymentId)}`);
    if (!found.ok) return json(200, found, origin); // e.g. payment_not_found: never approve blind
    const check = verifyPaymentAmount(found.data);
    if (!check.ok) return json(400, { ok: false, error: check.error }, origin);
    const r = await pi(`/payments/${encodeURIComponent(body.paymentId)}/approve`, { method: "POST" });
    return json(200, r, origin);
  }

  if (path === "/payments/complete") {
    if (!validId(body.paymentId)) return json(400, { ok: false, error: "invalid_payment_id" }, origin);
    if (!validId(body.txid)) return json(400, { ok: false, error: "invalid_txid" }, origin);
    const found = await pi(`/payments/${encodeURIComponent(body.paymentId)}`);
    if (!found.ok) return json(200, found, origin);
    const check = verifyPaymentAmount(found.data);
    if (!check.ok) return json(400, { ok: false, error: check.error }, origin);
    const piTxid = found.data && found.data.transaction && found.data.transaction.txid;
    if (piTxid && piTxid !== body.txid) return json(400, { ok: false, error: "txid_mismatch" }, origin);
    const r = await pi(`/payments/${encodeURIComponent(body.paymentId)}/complete`, {
      method: "POST",
      body: JSON.stringify({ txid: body.txid }),
    });
    return json(200, r, origin);
  }

  if (path === "/orders") {
    const country = cleanText(body.country, 60);
    const category = cleanText(body.category, 60);
    const consumer = cleanText(body.consumer, 40); // never echoed back; store encrypted + masked in DB phase
    const billAmount = Number(body.billAmount);
    if (!country || !category || !consumer || !Number.isFinite(billAmount) || billAmount <= 0) {
      return json(400, { ok: false, error: "invalid_order" }, origin);
    }
    return json(200, { ok: true, orderId: "ord-" + Date.now(), quotes: [] }, origin);
  }

  if (path === "/agents") {
    const name = cleanText(body.name, 80);
    const city = cleanText(body.city, 80);
    if (!name || !city) return json(400, { ok: false, error: "invalid_agent" }, origin);
    return json(200, { ok: true, waitlist: true }, origin);
  }

  return json(404, { ok: false, error: "not found" }, origin);
};
