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
//     * Premium was removed (31 Dec 2026): payments claiming it are rejected.
//     * Orders: expected amount must come from the server-side order record
//       (accepted quote + 1% flat fee; no minimum, no cap) once the DB is connected.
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
    ...(ALLOWED_ORIGINS.includes(origin) ? { "Access-Control-Allow-Headers": "Content-Type,Authorization", "Access-Control-Allow-Methods": "POST,OPTIONS" } : {}),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  },
  body: JSON.stringify(b),
});

// --- Rate-limit stub (see design note above) ---
const RATE_WINDOW_MS = 60_000;
const RATE_LIMITS = { "/payments/approve": 10, "/payments/complete": 10, "/orders": 20, "/requests": 20, "/agents": 10, "/verify": 30 };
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
  return String(h["x-nf-client-connection-ip"] || h["x-forwarded-for"] || h["client-ip"] || "unknown").split(",")[0].trim().slice(0, 64);
}

// --- Pi Platform API helper (server key from env only) ---
async function pi(path, opts = {}) {
  const key = process.env.PI_API_KEY || process.env.APIKEYPI;
  if (!key) return { ok: false, error: "PI_API_KEY not set in Netlify environment" };
  let r;
  try {
    r = await fetch("https://api.minepi.com/v2" + path, {
      ...opts, signal: AbortSignal.timeout(10000),
      headers: { Authorization: "Key " + key, "Content-Type": "application/json", ...(opts.headers || {}) },
    });
  } catch { return { ok: false, error: "pi_api_unreachable" }; }
  const t = await r.text();
  let d;
  try { d = JSON.parse(t); } catch { d = { raw: t }; }
  return { ok: r.ok, status: r.status, data: d };
}

// --- Server-side payment amount verification (see design note above) ---
const validId = (v) => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const cleanText = (v, max) => String(v ?? "").trim().slice(0, max);
function expectedAmountFor(payment) {
  const meta = (payment && payment.metadata) || {};
  if (meta.feature === "premium") return -1; // Premium removed; never approve it
  if (meta.orderId !== undefined && !validId(String(meta.orderId))) return -1;
  // TODO(database): if (meta.orderId) return lookupOrderTotalPi(meta.orderId);
  //   = accepted quote * 1.01 (1% flat fee, no minimum, no cap).
  return null; // unknown until order records are server-side; do not trust client
}
// Bond security: order cap is the LOWEST of locked bond, level cap, and the
// level the agent's completed-order history actually qualifies for. Bond must
// stay locked while orders are open / dispute period runs (enforced in DB phase).
const BOND_LEVELS = [
  { level: "starter", bondPi: 0.1, capPi: 0.1, minCompleted: 0 },
  { level: "trusted", bondPi: 0.5, capPi: 0.5, minCompleted: 50 },
  { level: "pro", bondPi: 2, capPi: 2, minCompleted: 200 },
];
function bondCapPi({ bondPi, completedOrders } = {}) {
  const bond = Number(bondPi), done = Number(completedOrders) || 0;
  if (!Number.isFinite(bond) || bond < BOND_LEVELS[0].bondPi) return 0;
  let cap = 0;
  for (const l of BOND_LEVELS) if (bond >= l.bondPi && done >= l.minCompleted) cap = l.capPi;
  return Math.min(bond, cap);
}
// Vendor quotes: only within practical bond cap, best price first, then fastest.
function sortVendorQuotes(quotes) {
  return (Array.isArray(quotes) ? quotes : [])
    .filter(q => q && Number.isFinite(Number(q.piAmount)) && Number(q.piAmount) >= 0.001 &&
      Number(q.piAmount) <= bondCapPi({ bondPi: q.bondPi, completedOrders: q.completedOrders ?? q.completed }))
    .map(q => ({ ...q, piAmount: Number(q.piAmount), feePi: +(Number(q.piAmount) * 0.01).toFixed(6), totalPi: +(Number(q.piAmount) * 1.01).toFixed(6) }))
    .sort((x, y) => x.totalPi - y.totalPi || Number(x.etaMinutes || 999) - Number(y.etaMinutes || 999));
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
    if (!/^Bearer [A-Za-z0-9._-]{10,512}$/.test(auth)) return json(200, { ok: false, error: "missing token" }, origin);
    try {
      const r = await fetch("https://api.minepi.com/v2/me", { headers: { Authorization: auth }, signal: AbortSignal.timeout(10000) });
      return json(200, { ok: r.ok }, origin);
    } catch { return json(200, { ok: false, error: "pi_api_unreachable" }, origin); }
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

  if (path === "/orders" || path === "/requests") {
    const country = cleanText(body.country, 60);
    const category = cleanText(body.category, 60);
    const consumer = cleanText(body.consumer, 40); // never echoed back; store encrypted + masked in DB phase
    const billAmount = Number(body.billAmount);
    const provider = cleanText(body.provider, 80); // actual provider name, identification only
    const service = cleanText(body.service, 40); // distinct service, if sent
    const requestTitle = cleanText(body.requestTitle, 120); // buyer: anything they want
    const requestDetails = cleanText(body.requestDetails, 500); // never echoed; DB phase: vendor-visible only as needed
    const quantity = Number(body.quantity ?? 1);
    const COUNTRIES = ["Afghanistan","Albania","Algeria","Andorra","Angola","Argentina","Armenia","Australia","Austria","Azerbaijan","Bahamas","Bahrain","Bangladesh","Barbados","Belarus","Belgium","Belize","Benin","Bhutan","Bolivia","Bosnia and Herzegovina","Botswana","Brazil","Brunei","Bulgaria","Burkina Faso","Burundi","Cambodia","Cameroon","Canada","Cape Verde","Central African Republic","Chad","Chile","China","Colombia","Comoros","Congo","Costa Rica","Croatia","Cuba","Cyprus","Czech Republic","Denmark","Djibouti","Dominican Republic","Ecuador","Egypt","El Salvador","Estonia","Ethiopia","Fiji","Finland","France","Gabon","Gambia","Georgia","Germany","Ghana","Greece","Grenada","Guatemala","Guinea","Guyana","Haiti","Honduras","Hungary","Iceland","India","Indonesia","Iran","Iraq","Ireland","Israel","Italy","Ivory Coast","Jamaica","Japan","Jordan","Kazakhstan","Kenya","Kuwait","Kyrgyzstan","Laos","Latvia","Lebanon","Lesotho","Liberia","Libya","Lithuania","Luxembourg","Madagascar","Malawi","Malaysia","Maldives","Mali","Malta","Mauritania","Mauritius","Mexico","Moldova","Monaco","Mongolia","Montenegro","Morocco","Mozambique","Myanmar","Namibia","Nepal","Netherlands","New Zealand","Nicaragua","Niger","Nigeria","North Macedonia","Norway","Oman","Pakistan","Palestine","Panama","Papua New Guinea","Paraguay","Peru","Philippines","Poland","Portugal","Qatar","Romania","Russia","Rwanda","Saudi Arabia","Senegal","Serbia","Seychelles","Sierra Leone","Singapore","Slovakia","Slovenia","Somalia","South Africa","South Korea","South Sudan","Spain","Sri Lanka","Sudan","Suriname","Sweden","Switzerland","Syria","Taiwan","Tajikistan","Tanzania","Thailand","Timor-Leste","Togo","Trinidad and Tobago","Tunisia","Turkey","Turkmenistan","Uganda","Ukraine","UAE","United Kingdom","United States","Uruguay","Uzbekistan","Venezuela","Vietnam","Yemen","Zambia","Zimbabwe","Other country"];
    const CATEGORIES = ["Mobile Top-up / Data","Home Internet","Electricity","Water / Gas","Education Fees","Subscriptions","Products","Services","Other Bill"];
    const TOP10_SERVICES = ["Mobile Recharge","Mobile Data","Home Internet","Electricity","Water","Gas / LPG","Education","TV / DTH","Subscriptions","Products","Local Bills"];
    const quoteOnly = !!requestTitle || ["Products","Subscriptions","Services"].includes(category);
    if (!COUNTRIES.includes(country) || !CATEGORIES.includes(category) ||
        (service && !TOP10_SERVICES.includes(service) && !CATEGORIES.includes(service)) ||
        (provider && !/^[A-Za-z0-9 ()/&.,'-]{2,80}$/.test(provider)) ||
        /[<>]/.test(requestTitle) || /[<>]/.test(requestDetails) ||
        !Number.isInteger(quantity) || quantity < 1 || quantity > 100 ||
        (!quoteOnly && !/^[0-9+\- ]{5,20}$/.test(consumer)) ||
        (consumer && !/^[0-9+\- ]{5,20}$/.test(consumer)) ||
        !Number.isFinite(billAmount) || billAmount < 0 || billAmount > 1_000_000 ||
        (!quoteOnly && billAmount <= 0)) {
      return json(400, { ok: false, error: "invalid_order" }, origin);
    }
    // Consumer reference is not stored/logged/echoed in this stub. DB phase:
    // store AEAD ciphertext + masked display only, assigned-agent access only.
    return json(200, { ok: true, orderId: "ord-" + crypto.randomUUID(), requestType: quoteOnly ? "buyer_request" : "bill", feeRate: 0.01, quotes: [], note: "Vendor quotes are bond-capped and sorted best price first when live vendors are connected." }, origin);
  }

  if (path === "/agents") {
    const name = cleanText(body.name, 80);
    const city = cleanText(body.city, 80);
    const country = cleanText(body.country, 60);
    const service = cleanText(body.service, 40);
    const COUNTRIES = ["Afghanistan","Albania","Algeria","Andorra","Angola","Argentina","Armenia","Australia","Austria","Azerbaijan","Bahamas","Bahrain","Bangladesh","Barbados","Belarus","Belgium","Belize","Benin","Bhutan","Bolivia","Bosnia and Herzegovina","Botswana","Brazil","Brunei","Bulgaria","Burkina Faso","Burundi","Cambodia","Cameroon","Canada","Cape Verde","Central African Republic","Chad","Chile","China","Colombia","Comoros","Congo","Costa Rica","Croatia","Cuba","Cyprus","Czech Republic","Denmark","Djibouti","Dominican Republic","Ecuador","Egypt","El Salvador","Estonia","Ethiopia","Fiji","Finland","France","Gabon","Gambia","Georgia","Germany","Ghana","Greece","Grenada","Guatemala","Guinea","Guyana","Haiti","Honduras","Hungary","Iceland","India","Indonesia","Iran","Iraq","Ireland","Israel","Italy","Ivory Coast","Jamaica","Japan","Jordan","Kazakhstan","Kenya","Kuwait","Kyrgyzstan","Laos","Latvia","Lebanon","Lesotho","Liberia","Libya","Lithuania","Luxembourg","Madagascar","Malawi","Malaysia","Maldives","Mali","Malta","Mauritania","Mauritius","Mexico","Moldova","Monaco","Mongolia","Montenegro","Morocco","Mozambique","Myanmar","Namibia","Nepal","Netherlands","New Zealand","Nicaragua","Niger","Nigeria","North Macedonia","Norway","Oman","Pakistan","Palestine","Panama","Papua New Guinea","Paraguay","Peru","Philippines","Poland","Portugal","Qatar","Romania","Russia","Rwanda","Saudi Arabia","Senegal","Serbia","Seychelles","Sierra Leone","Singapore","Slovakia","Slovenia","Somalia","South Africa","South Korea","South Sudan","Spain","Sri Lanka","Sudan","Suriname","Sweden","Switzerland","Syria","Taiwan","Tajikistan","Tanzania","Thailand","Timor-Leste","Togo","Trinidad and Tobago","Tunisia","Turkey","Turkmenistan","Uganda","Ukraine","UAE","United Kingdom","United States","Uruguay","Uzbekistan","Venezuela","Vietnam","Yemen","Zambia","Zimbabwe","Other country"];
    const AGENT_SERVICES = ["Mobile Recharge","Internet / Utilities","Education Fees","Subscriptions","Products","All local bills","All services and products"];
    if (!name || !city || !COUNTRIES.includes(country) || (service && !AGENT_SERVICES.includes(service))) return json(400, { ok: false, error: "invalid_agent" }, origin);
    // Waitlist only: no agent is activated and no bond is accepted here.
    // Activation requires verified Pi identity + locked bond in the DB phase.
    return json(200, { ok: true, waitlist: true, bondCapPreviewPi: bondCapPi(body), note: "Preview only: cap applies after verified locked bond." }, origin);
  }

  return json(404, { ok: false, error: "not found" }, origin);
};

exports._bondCapPi = bondCapPi;
exports._sortVendorQuotes = sortVendorQuotes; // for local tests only; Netlify uses exports.handler
