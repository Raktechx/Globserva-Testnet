// Globserva market API (Cloudflare Pages Function + D1).
// Security/privacy design:
// - Writes require a Pi access token verified server-side via Pi /me.
//   Buyer/seller identity is derived from that token, never from the body.
// - POST + JSON only, small body cap, allowlisted categories, length caps,
//   angle-bracket rejection, in-memory per-IP rate limit (best-effort on
//   serverless; production also needs Cloudflare rate-limiting rules).
// - Data minimisation: request details and consumer references are NOT
//   stored here. Consumer reference belongs in the encrypted order flow
//   (see docs/DATABASE-SCHEMA.sql), shared only with the assigned agent.
// - Sellers are created as "pending" and cannot quote until verified
//   (Pi identity + locked bond) by an admin process outside this endpoint.
// - Money note: live Testnet D1 uses REAL Pi amounts capped at the 0.1 Pi
//   Starter bond. Mainnet schema uses integer 10^-7 Pi units; do not carry
//   REAL money columns into Mainnet.
const ALLOWED_ORIGINS = [
  "https://globserva-testnet.pages.dev",
  "https://globserva8074.pinet.com",
];
const CATEGORIES = new Set([
  "Mobile Top-up / Data", "Mobile Recharge", "Home Internet", "Electricity",
  "Water / Gas", "Education Fees", "Subscriptions", "Products", "Services",
  "Other Bill", "Electronics", "Fashion", "Home & Kitchen", "Beauty & Health",
  "Grocery", "Travel", "Freelance Services", "Digital Services",
  "Recharge & Bills", "Local Shops", "Anything on Pi",
  "Internet / Utilities", "All local bills", "All services and products",
]);
const FEE_RATE = 0.02; // 2% flat, no minimum, no maximum
const MAX_BODY_BYTES = 8192;

// Best-effort per-isolate rate limit. Not shared across isolates, so this
// only slows abuse; enable Cloudflare rate-limiting rules for production.
const buckets = new Map();
function rateLimited(ip, action) {
  const limit = action === "sellers" ? 10 : 20;
  const now = Date.now();
  const key = ip + "|" + action;
  let b = buckets.get(key);
  if (!b || now >= b.resetAt) {
    b = { count: 0, resetAt: now + 60_000 };
    buckets.set(key, b);
    if (buckets.size > 5000) for (const [k, v] of buckets) if (now >= v.resetAt) buckets.delete(k);
  }
  b.count += 1;
  return b.count > limit;
}

const clean = (v, max) => String(v ?? "").trim().slice(0, max);
const hasMarkup = (s) => /[<>]/.test(s);
// Reject obvious personal data in free-text titles (phone/account-like digit
// runs, emails, secret keywords). Titles are for service names only.
const looksSensitive = (s) =>
  /\d[\d+\- ]{6,}\d/.test(s) || /@/.test(s) ||
  /passphrase|password|private key|seed phrase/i.test(s);

async function verifyPiUser(request) {
  const auth = request.headers.get("Authorization") || "";
  if (!/^Bearer [A-Za-z0-9._-]{10,512}$/.test(auth)) return null;
  try {
    const r = await fetch("https://api.minepi.com/v2/me", {
      headers: { Authorization: auth },
      signal: AbortSignal.timeout(10000),
    });
    if (!r.ok) return null;
    const me = await r.json().catch(() => null);
    const username = clean(me && me.username, 60);
    return username ? { username } : null;
  } catch { return null; }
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
  const action = url.searchParams.get("action");
  if (!action) return json({ ok: true, service: "Globserva market" });
  if (action !== "sellers" && action !== "requests") return json({ ok: false, error: "unknown_action" }, 404);
  if (request.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
  if (!(request.headers.get("Content-Type") || "").includes("application/json"))
    return json({ ok: false, error: "json_required" }, 415);
  if (!env.DB) return json({ ok: false, error: "database_binding_pending" }, 503);

  const ip = clean(request.headers.get("CF-Connecting-IP") || "unknown", 64);
  if (rateLimited(ip, action)) return json({ ok: false, error: "rate_limited" }, 429);

  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return json({ ok: false, error: "body_too_large" }, 413);
  let body;
  try { body = JSON.parse(raw || "{}"); } catch { return json({ ok: false, error: "invalid_json" }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body))
    return json({ ok: false, error: "invalid_body" }, 400);

  const user = await verifyPiUser(request);
  if (!user) return json({ ok: false, error: "pi_login_required" }, 401);

  try {
    if (action === "sellers") {
      const name = clean(body.name, 80);
      const country = clean(body.country, 60);
      const city = clean(body.city, 60);
      const category = clean(body.category, 60);
      const price = Number(body.price);
      const eta = Number(body.eta ?? 15);
      if (!name || !city || hasMarkup(name) || hasMarkup(city) || looksSensitive(name) ||
          !/^[A-Za-z][A-Za-z .'-]{1,59}$/.test(country) || !CATEGORIES.has(category) ||
          !Number.isFinite(price) || price < 0.001 || price > 0.1 ||
          !Number.isInteger(eta) || eta < 1 || eta > 10080) {
        return json({ ok: false, error: "invalid_seller" }, 400);
      }
      const existing = await env.DB.prepare("SELECT id,status FROM sellers WHERE pi_username=? AND category=? LIMIT 1").bind(user.username, category).first();
      if (existing) return json({ ok: true, sellerId: existing.id, status: existing.status === "active" ? "active" : "pending_verification", duplicate: true });
      const id = crypto.randomUUID();
      await env.DB.prepare(
        "INSERT INTO sellers(id,pi_username,name,country,city,category,auto_quote_pi,eta_minutes,bond_pi,status) VALUES(?,?,?,?,?,?,?,?,?,?)"
      ).bind(id, user.username, name, country, city, category,
             +price.toFixed(6), eta, 0.1, "pending").run();
      return json({ ok: true, sellerId: id, status: "pending_verification" });
    }

    // action === "requests"
    const title = clean(body.title, 120);
    const country = clean(body.country, 60);
    const category = clean(body.category, 60);
    const provider = clean(body.provider, 80);
    const quantity = Number(body.quantity ?? 1);
    if (!title || hasMarkup(title) || looksSensitive(title) ||
        !/^[A-Za-z][A-Za-z .'-]{1,59}$/.test(country) || !CATEGORIES.has(category) ||
        (provider && !/^[A-Za-z0-9 ()/&.,'-]{2,80}$/.test(provider)) ||
        !Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
      return json({ ok: false, error: "invalid_request" }, 400);
    }
    const id = crypto.randomUUID();
    // details column intentionally left empty: free-text details may contain
    // consumer references and are not stored until the encrypted order flow.
    await env.DB.prepare(
      "INSERT INTO requests(id,buyer,title,details,country,category,provider,quantity) VALUES(?,?,?,?,?,?,?,?)"
    ).bind(id, user.username, title, "", country, category, provider, quantity).run();

    const rows = await env.DB.prepare(
      "SELECT id,name,country,category,auto_quote_pi,eta_minutes,bond_pi,completed FROM sellers " +
      "WHERE country=? AND status='active' AND (category=? OR category='All services and products' OR category='All local bills') " +
      "ORDER BY auto_quote_pi ASC, eta_minutes ASC LIMIT 10"
    ).bind(country, category).all();
    const quotes = (rows.results || [])
      .map((s) => ({ s, unit: Number(s.auto_quote_pi), bond: Number(s.bond_pi) || 0 }))
      .filter(({ unit, bond }) => Number.isFinite(unit) && unit >= 0.001 && unit * quantity <= bond)
      .map(({ s, unit, bond }, i) => {
        const piAmount = +(unit * quantity).toFixed(6);
        return {
          id: s.id, agent: s.name,
          rating: s.completed ? String(s.completed) + " orders" : "New seller",
          completed: s.completed, bondPi: bond, piAmount,
          feePi: +(piAmount * FEE_RATE).toFixed(6),
          totalPi: +(piAmount * (1 + FEE_RATE)).toFixed(6),
          etaMinutes: s.eta_minutes,
          label: i === 0 ? "Best price" : i === 1 ? "Best value" : "More choice",
        };
      });
    return json({ ok: true, requestId: id, feeRate: FEE_RATE, quotes });
  } catch {
    return json({ ok: false, error: "market_error" }, 500);
  }
}
