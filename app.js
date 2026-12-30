// Globserva frontend — Pi SDK sandbox build.
// sandbox:true = Pi Testnet. Set sandbox:false only for the Mainnet app.
const SANDBOX = true;
let accessToken = null;
let currentOrderId = null;

const $ = (id) => document.getElementById(id);
const setStatus = (t) => { $("status").textContent = t; };

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
    },
    body: JSON.stringify(body || {}),
  });
  return res.json();
}

function onIncompletePaymentFound(payment) {
  // Send to backend so it can complete the interrupted payment.
  return api("/api/payments/complete", {
    paymentId: payment.identifier,
    txid: payment.transaction && payment.transaction.txid,
  });
}

async function initPi() {
  if (!window.Pi) { setStatus("Open in Pi Browser for Pi login (demo mode here)"); return; }
  await window.Pi.init({ version: "2.0", sandbox: SANDBOX });
  setStatus(SANDBOX ? "Pi Testnet sandbox ready" : "Pi Mainnet ready");
}

$("login").onclick = async () => {
  if (!window.Pi) { setStatus("Pi SDK not available — open in Pi Browser"); return; }
  try {
    const auth = await window.Pi.authenticate(["username", "payments"], onIncompletePaymentFound);
    accessToken = auth.accessToken;
    const verified = await api("/api/verify", {});
    setStatus(`Hello, ${auth.user.username} (verified: ${verified.ok ? "yes" : "pending"})`);
  } catch (e) { setStatus("Login failed: " + e.message); }
};

function payPi(amount, memo, metadata) {
  if (!window.Pi) { setStatus("Pi SDK not available — open in Pi Browser"); return; }
  window.Pi.createPayment(
    { amount, memo, metadata },
    {
      onReadyForServerApproval: (paymentId) => api("/api/payments/approve", { paymentId }),
      onReadyForServerCompletion: async (paymentId, txid) => {
        const r = await api("/api/payments/complete", { paymentId, txid });
        setStatus(r.ok ? "Payment complete. Pi held for your order." : "Completion pending");
      },
      onCancel: () => setStatus("Payment cancelled"),
      onError: (err) => setStatus("Payment error: " + err.message),
    }
  );
}

$("requestQuotes").onclick = async () => {
  const body = {
    country: $("country").value,
    category: $("category").value,
    consumer: $("consumer").value.trim(),
    billAmountInr: Number($("billAmount").value),
  };
  if (!body.consumer || !body.billAmountInr) { setStatus("Enter number and bill amount"); return; }
  const r = await api("/api/orders", body);
  if (!r.ok) { setStatus("Order failed"); return; }
  currentOrderId = r.orderId;
  $("quotes").classList.remove("hidden");
  $("quoteList").innerHTML = r.quotes.map((q) => `
    <div class="quote">
      <div><strong>${q.agent}</strong> · ★ ${q.rating} · ${q.completed} bills · bond ${q.bondPi} Pi</div>
      <div class="pi">${q.piAmount} Pi <span class="note">+ 0.5 Pi platform fee · ~${q.etaMinutes} min</span></div>
      <button data-quote="${q.id}" data-pi="${q.piAmount}">Choose &amp; Pay Pi</button>
    </div>`).join("");
  document.querySelectorAll("[data-quote]").forEach((btn) => {
    btn.onclick = () => {
      const total = Number(btn.dataset.pi) + 0.5;
      payPi(total, "Globserva bill payment", { orderId: currentOrderId, quoteId: btn.dataset.quote });
    };
  });
};

$("premium").onclick = () => payPi(10, "Globserva Premium 1 month", { feature: "premium" });

initPi();
