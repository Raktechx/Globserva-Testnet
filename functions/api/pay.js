// Globserva Pi payment backend (Cloudflare Pages Function, Testnet).
// - Pi access token verified server-side via Pi /me; payment must belong
//   to that same user (user_uid match) before approve/complete.
// - Amount bound to the Testnet Starter cap: quote <= 0.1 Pi bond cap,
//   total incl. 2% flat fee <= 0.102 Pi. Fail closed above that until
//   server-side order totals + higher verified bond levels exist.
// - POST + JSON only, 4 KB body cap, CORS allowlist, per-IP rate-limit
//   stub (enable Cloudflare rate-limiting rules in production).
// - Idempotent: already-approved/completed payments return ok without
//   re-calling Pi. Complete requires txid matching the payment record.
// - API key only from server secret env (PI_API_KEY); never logged/echoed.
const ALLOWED_ORIGINS = [
  "https://globserva-testnet.pages.dev",
  "https://globserva8074.pinet.com",
];
const MAX_TOTAL_PI = 0.102; // 0.1 Pi Starter quote cap + 2% flat fee
const MAX_BODY_BYTES = 4096;

const buckets = new Map();
function rateLimited(ip) {
  const now = Date.now();
  let b = buckets.get(ip);
  if (!b || now >= b.resetAt) {
    b = { count: 0, resetAt: now + 60_000 };
    buckets.set(ip, b);
    if (buckets.size > 5000) for (const [k, v] of buckets) if (now >= v.resetAt) buckets.delete(k);
  }
  b.count += 1;
  return b.count > 30;
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const origin = request.headers.get("Origin") || "";
  const headers = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...(ALLOWED_ORIGINS.includes(origin)
      ? { "Access-Control-Allow-Origin": origin, Vary: "Origin",
          "Access-Control-Allow-Methods": "POST,OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type,Authorization" }
      : {}),
  };
  const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers });

  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
  if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
  if (!(request.headers.get("Content-Type") || "").includes("application/json"))
    return json({ ok: false, error: "json_required" }, 415);
  const action = url.searchParams.get("action");
  if (!["verify", "approve", "complete"].includes(action))
    return json({ ok: false, error: "bad_action" }, 400);
  const key = env.PI_API_KEY || env.APIKEYPI;
  if (!key) return json({ ok: false, error: "pi_api_key_pending" }, 503);
  if (rateLimited(String(request.headers.get("CF-Connecting-IP") || "unknown").slice(0, 64)))
    return json({ ok: false, error: "rate_limited" }, 429);

  const auth = request.headers.get("Authorization") || "";
  if (!/^Bearer [A-Za-z0-9._-]{10,512}$/.test(auth))
    return json({ ok: false, error: "pi_login_required" }, 401);
  let me;
  try {
    const r = await fetch("https://api.minepi.com/v2/me", {
      headers: { Authorization: auth }, signal: AbortSignal.timeout(10000),
    });
    if (!r.ok) return json({ ok: false, error: "pi_login_invalid" }, 401);
    me = await r.json().catch(() => null);
  } catch { return json({ ok: false, error: "pi_login_invalid" }, 401); }
  if (!me || !me.uid) return json({ ok: false, error: "pi_login_invalid" }, 401);
  if (action === "verify") return json({ ok: true });

  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return json({ ok: false, error: "body_too_large" }, 413);
  let body;
  try { body = JSON.parse(raw || "{}"); } catch { return json({ ok: false, error: "invalid_json" }, 400); }
  const paymentId = String((body && body.paymentId) || "");
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(paymentId))
    return json({ ok: false, error: "bad_payment" }, 400);

  const piHeaders = { Authorization: "Key " + key, "Content-Type": "application/json" };
  let payment;
  try {
    const get = await fetch("https://api.minepi.com/v2/payments/" + encodeURIComponent(paymentId),
      { headers: piHeaders, signal: AbortSignal.timeout(10000) });
    if (!get.ok) return json({ ok: false, error: "payment_not_found" }, 404);
    payment = await get.json().catch(() => null);
  } catch { return json({ ok: false, error: "payment_lookup_failed" }, 502); }
  if (!payment) return json({ ok: false, error: "payment_not_found" }, 404);
  if (String(payment.user_uid || "") !== String(me.uid))
    return json({ ok: false, error: "payment_user_mismatch" }, 403);
  const amount = Number(payment.amount);
  if (!Number.isFinite(amount) || amount <= 0 || amount > MAX_TOTAL_PI)
    return json({ ok: false, error: "amount_outside_testnet_cap" }, 400);
  const status = payment.status || {};

  try {
    if (action === "approve") {
      if (status.developer_approved || status.developer_completed)
        return json({ ok: true, already: true });
      if (status.cancelled || status.user_cancelled)
        return json({ ok: false, error: "payment_cancelled" }, 409);
      const r = await fetch("https://api.minepi.com/v2/payments/" + encodeURIComponent(paymentId) + "/approve",
        { method: "POST", headers: piHeaders, signal: AbortSignal.timeout(10000) });
      return json({ ok: r.ok, ...(r.ok ? {} : { error: "approve_failed" }) }, r.ok ? 200 : 502);
    }
    // complete
    const txid = String((body && body.txid) || "");
    if (!/^[A-Za-z0-9_-]{8,256}$/.test(txid))
      return json({ ok: false, error: "bad_txid" }, 400);
    const recordedTxid = payment.transaction && payment.transaction.txid;
    if (recordedTxid && recordedTxid !== txid)
      return json({ ok: false, error: "txid_mismatch" }, 409);
    if (status.developer_completed) return json({ ok: true, already: true });
    const r = await fetch("https://api.minepi.com/v2/payments/" + encodeURIComponent(paymentId) + "/complete",
      { method: "POST", headers: piHeaders, body: JSON.stringify({ txid }),
        signal: AbortSignal.timeout(10000) });
    return json({ ok: r.ok, ...(r.ok ? {} : { error: "complete_failed" }) }, r.ok ? 200 : 502);
  } catch { return json({ ok: false, error: "pi_api_unreachable" }, 502); }
}
