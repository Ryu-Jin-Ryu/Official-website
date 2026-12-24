require("dotenv").config();
const express = require("express");
const path = require("path");
const crypto = require("crypto");
const Stripe = require("stripe");
const {
  CSV_FILE,
  upsertSupport,
  getSupportBySessionId,
  listSupports,
  deleteSupportByKey
} = require("./db");

const app = express();
const PORT = process.env.PORT || 3000;
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const ADMIN_KEY = process.env.ADMIN_KEY || "";
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || "";
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || "";

const stripe = STRIPE_SECRET_KEY ? new Stripe(STRIPE_SECRET_KEY) : null;

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ALLOWED_METHODS = new Set(["alipay", "paypal", "card"]);

const generateRefId = (date = new Date()) => {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  const rand = crypto.randomBytes(3).toString("hex").toUpperCase();
  return `RJR-${y}${m}${d}-${rand}`;
};

const parseAmountToHkd = (rawAmount) => {
  if (typeof rawAmount !== "string") return null;
  const cleaned = rawAmount.replace(/HKD\s*\$?/i, "").replace(/,/g, "").trim();
  if (!/^\d+(\.\d{1,2})?$/.test(cleaned)) return null;
  const value = Number.parseFloat(cleaned);
  if (!Number.isFinite(value) || value <= 0) return null;
  return {
    display: `HKD $ ${value.toFixed(2)}`,
    unitAmount: Math.round(value * 100)
  };
};

const verifyAdminKey = (candidate) => {
  if (!ADMIN_KEY || !candidate) return false;
  const a = Buffer.from(String(candidate));
  const b = Buffer.from(String(ADMIN_KEY));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
};

const AUTH_RATE_WINDOW_MS = 15 * 60 * 1000;
const AUTH_MAX_FAILURES = 5;
const authFailuresByIp = new Map();

const getClientIp = (req) => {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim()) {
    return forwarded.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || req.ip || "unknown";
};

const pruneAuthFailures = (now = Date.now()) => {
  for (const [ip, entry] of authFailuresByIp.entries()) {
    const expiredWindow = now - entry.windowStart >= AUTH_RATE_WINDOW_MS;
    const lockEnded = !entry.lockedUntil || entry.lockedUntil <= now;
    if (expiredWindow && lockEnded) {
      authFailuresByIp.delete(ip);
    }
  }
};

const checkAuthRateLimit = (req, res, next) => {
  const now = Date.now();
  pruneAuthFailures(now);

  const ip = getClientIp(req);
  const entry = authFailuresByIp.get(ip);

  if (entry?.lockedUntil && entry.lockedUntil > now) {
    const retryAfterSec = Math.ceil((entry.lockedUntil - now) / 1000);
    res.set("Retry-After", String(retryAfterSec));
    return res.status(429).json({
      error: "登入嘗試過多，請稍後再試",
      retryAfterSec
    });
  }

  req.authClientIp = ip;
  next();
};

const recordAuthFailure = (ip) => {
  const now = Date.now();
  const current = authFailuresByIp.get(ip);

  if (!current || now - current.windowStart >= AUTH_RATE_WINDOW_MS) {
    authFailuresByIp.set(ip, {
      count: 1,
      windowStart: now,
      lockedUntil: 0
    });
    return;
  }

  current.count += 1;
  if (current.count >= AUTH_MAX_FAILURES) {
    current.lockedUntil = now + AUTH_RATE_WINDOW_MS;
  }
};

const clearAuthFailures = (ip) => {
  authFailuresByIp.delete(ip);
};

const ADMIN_TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const adminTokens = new Map();

const pruneExpiredTokens = () => {
  const now = Date.now();
  for (const [token, expiresAt] of adminTokens.entries()) {
    if (expiresAt <= now) {
      adminTokens.delete(token);
    }
  }
};

const issueAdminToken = () => {
  pruneExpiredTokens();
  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = Date.now() + ADMIN_TOKEN_TTL_MS;
  adminTokens.set(token, expiresAt);
  return { token, expiresAt };
};

const requireAdminToken = (req, res, next) => {
  pruneExpiredTokens();
  const authHeader = String(req.headers.authorization || "");
  const match = authHeader.match(/^Bearer\s+([a-f0-9]{64})$/i);
  if (!match) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  const token = match[1];
  const expiresAt = adminTokens.get(token);
  if (!expiresAt || expiresAt <= Date.now()) {
    adminTokens.delete(token);
    return res.status(401).json({ error: "Token expired or invalid" });
  }

  req.adminToken = token;
  req.adminTokenExpiresAt = expiresAt;
  next();
};

app.post("/api/webhook", express.raw({ type: "application/json" }), (req, res) => {
  let event;

  if (stripe && STRIPE_WEBHOOK_SECRET) {
    const sig = req.headers["stripe-signature"];
    try {
      event = stripe.webhooks.constructEvent(req.body, sig, STRIPE_WEBHOOK_SECRET);
    } catch (err) {
      return res.status(400).send(`Webhook Error: ${err.message}`);
    }
  } else {
    try {
      event = JSON.parse(req.body.toString("utf8"));
    } catch {
      return res.status(400).send("Invalid JSON");
    }
  }

  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    const meta = session.metadata || {};
    const amountTotal =
      typeof session.amount_total === "number"
        ? `HKD $ ${(session.amount_total / 100).toFixed(2)}`
        : meta.amount || "HKD $ 0.00";

    upsertSupport({
      ref: meta.ref || generateRefId(),
      sessionId: session.id,
      status: "paid",
      nickname: (meta.nickname || "").trim(),
      email: (session.customer_details?.email || meta.email || "").trim(),
      amount: amountTotal,
      method: meta.method || "card",
      message: (meta.message || "").trim(),
      createdAt: new Date().toISOString()
    });
  }

  res.json({ received: true });
});

app.use(express.json({ limit: "64kb" }));
app.use(express.static(__dirname));

app.get("/main", (req, res) => res.sendFile(path.join(__dirname, "main.html")));
app.get("/support", (req, res) => res.sendFile(path.join(__dirname, "support.html")));
app.get("/success", (req, res) => res.sendFile(path.join(__dirname, "success.html")));
app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "admin.html")));

app.post("/api/create-checkout-session", async (req, res) => {
  const nickname = String(req.body?.nickname || "").trim().slice(0, 60);
  const email = String(req.body?.email || "").trim().slice(0, 120);
  const method = String(req.body?.method || "").trim();
  const message = String(req.body?.message || "").trim().slice(0, 300);
  const parsedAmount = parseAmountToHkd(String(req.body?.amount || ""));

  if (!EMAIL_REGEX.test(email)) {
    return res.status(400).json({ error: "請輸入有效的 Email" });
  }
  if (!parsedAmount) {
    return res.status(400).json({ error: "金額格式不正確" });
  }
  if (!ALLOWED_METHODS.has(method)) {
    return res.status(400).json({ error: "不支援的支付方式" });
  }

  const ref = generateRefId();
  const createdAt = new Date().toISOString();

  if (!stripe) {
    const testSessionId = `cs_test_${crypto.randomBytes(8).toString("hex")}`;
    upsertSupport({
      ref,
      sessionId: testSessionId,
      status: "test_pending",
      nickname,
      email,
      amount: parsedAmount.display,
      method,
      message,
      createdAt
    });
    return res.json({
      url: `${BASE_URL}/success?session_id=${encodeURIComponent(testSessionId)}`,
      sessionId: testSessionId
    });
  }

  const paymentMethodTypes = method === "alipay" ? ["alipay"] : ["card"];

  try {
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      customer_email: email,
      payment_method_types: paymentMethodTypes,
      line_items: [
        {
          price_data: {
            currency: "hkd",
            product_data: { name: "龍神竜 支持 / Support" },
            unit_amount: parsedAmount.unitAmount
          },
          quantity: 1
        }
      ],
      metadata: {
        ref,
        nickname,
        email,
        amount: parsedAmount.display,
        method,
        message
      },
      success_url: `${BASE_URL}/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${BASE_URL}/support?canceled=1`
    });

    upsertSupport({
      ref,
      sessionId: session.id,
      status: "created",
      nickname,
      email,
      amount: parsedAmount.display,
      method,
      message,
      createdAt
    });

    return res.json({ url: session.url, sessionId: session.id });
  } catch (err) {
    return res.status(500).json({ error: err.message || "建立付款工作階段失敗" });
  }
});

app.get("/api/checkout-session", async (req, res) => {
  const sessionId = String(req.query?.session_id || "").trim();
  if (!sessionId) {
    return res.status(400).json({ error: "缺少 session_id" });
  }

  const localRecord = getSupportBySessionId(sessionId);

  if (stripe && sessionId.startsWith("cs_") && !sessionId.startsWith("cs_test_")) {
    try {
      const session = await stripe.checkout.sessions.retrieve(sessionId);
      if (session.payment_status !== "paid") {
        return res.status(402).json({ error: "尚未完成付款 / Payment pending" });
      }
      const meta = session.metadata || {};
      return res.json({
        ref: localRecord?.ref || meta.ref || session.id,
        nickname: localRecord?.nickname ?? meta.nickname ?? "",
        amount: localRecord?.amount || `HKD $ ${((session.amount_total || 0) / 100).toFixed(2)}`,
        method: localRecord?.method || meta.method || "card",
        message: localRecord?.message ?? meta.message ?? "",
        createdAt: localRecord?.created_at || new Date(session.created * 1000).toISOString()
      });
    } catch {
      return res.status(404).json({ error: "找不到付款紀錄" });
    }
  }

  if (!localRecord) {
    return res.status(404).json({ error: "找不到紀錄" });
  }

  return res.json({
    ref: localRecord.ref,
    nickname: localRecord.nickname,
    amount: localRecord.amount,
    method: localRecord.method,
    message: localRecord.message,
    createdAt: localRecord.created_at
  });
});

app.post("/api/admin/auth", checkAuthRateLimit, (req, res) => {
  if (!verifyAdminKey(req.body?.key)) {
    recordAuthFailure(req.authClientIp);
    return res.status(401).json({ error: "Unauthorized" });
  }

  clearAuthFailures(req.authClientIp);
  const { token, expiresAt } = issueAdminToken();
  res.json({
    ok: true,
    token,
    expiresAt: new Date(expiresAt).toISOString()
  });
});

app.post("/api/admin/logout", requireAdminToken, (req, res) => {
  adminTokens.delete(req.adminToken);
  res.json({ ok: true });
});

app.get("/api/admin/supports", requireAdminToken, (req, res) => {
  const q = String(req.query.q || "").trim();
  const status = String(req.query.status || "").trim();
  const rows = listSupports({ q, status });
  res.json({ count: rows.length, records: rows });
});

app.delete("/api/admin/supports/:sessionId", requireAdminToken, (req, res) => {
  const sessionId = decodeURIComponent(String(req.params.sessionId || "")).trim();
  if (!sessionId) {
    return res.status(400).json({ error: "缺少 sessionId" });
  }

  const deleted = deleteSupportByKey(sessionId);
  if (!deleted) {
    return res.status(404).json({ error: "找不到該筆紀錄" });
  }

  res.json({ ok: true, deleted: sessionId });
});

app.get("/api/admin/export.csv", requireAdminToken, (req, res) => {
  res.download(CSV_FILE, "supports.csv");
});

app.listen(PORT, () => {
  console.log(`Server running at ${BASE_URL}`);
});
