import "dotenv/config";
import express from "express";
import cors from "cors";
import mysql from "mysql2/promise";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import rateLimit from "express-rate-limit";
import nodemailer from "nodemailer";
import { openapiSpec } from "./openapi.js";

const pool = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "root",
  database: process.env.DB_NAME || "crm",
  dateStrings: true, // avoid JS Date/timezone conversion on DATE/DATETIME columns
  charset: "utf8mb4", // without this, non-ASCII (em-dashes, "Rp" formatting, etc.) gets mangled
});

const app = express();
app.use(cors());
app.use(express.json());

// Swagger UI loaded from a CDN — no swagger-ui-express dep for one static page.
app.get("/api/openapi.json", (_req, res) => res.json(openapiSpec));
app.get("/api/docs", (_req, res) => res.type("html").send(`<!DOCTYPE html>
<html><head><title>Flowdesk CRM API docs</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">
</head><body><div id="swagger-ui"></div>
<script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>window.onload = () => SwaggerUIBundle({ url: '/api/openapi.json', dom_id: '#swagger-ui' })</script>
</body></html>`));

// proves FE -> BE -> MySQL is wired end to end
app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, db: "connected" });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// ---- auth ----
// ponytail: a single ~8h JWT, no refresh-token rotation/Redis session store —
// this is a small single-tenant CRM, not a multi-org SaaS. The uploaded
// Flowdesk-System-Design spec (JWKS, Postgres RLS, Redis-backed refresh
// rotation, org_id everywhere) is the enterprise-scale version of this same
// model; add that machinery if/when there's actually more than one tenant.
const JWT_SECRET = process.env.JWT_SECRET || "dev-only-secret-change-me";
const TOKEN_TTL = "8h";

// Brute-force guards — credential stuffing on login/signup, OTP guessing on the
// password-reset flow. Keyed by IP; good enough for a single-tenant CRM behind
// one origin, swap for a Redis-backed store before running multiple instances.
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 10, standardHeaders: true, legacyHeaders: false,
  message: { error: "too_many_requests" },
});
const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 5, standardHeaders: true, legacyHeaders: false,
  message: { error: "too_many_requests" },
});

// ---- password reset (email OTP) ----
const OTP_TTL_MS = 10 * 60 * 1000; // 10 minutes
const OTP_MAX_ATTEMPTS = 5;
const RESET_TOKEN_TTL = "10m";

// SMTP lives in `platform_settings` (one row), editable from the Platform
// Console — not env vars, so a credential change takes effect on the very
// next email, no redeploy. With no host configured, the OTP is logged
// instead so the flow is testable without any mail setup at all.
async function sendOtpEmail(to, otp, purpose = "reset") {
  const copy = purpose === "signup"
    ? { subject: "Verify your email for Flowdesk", label: "verification", body: "Your email verification code" }
    : { subject: "Your Flowdesk password reset code", label: "password reset", body: "Your password reset code" };
  const [[s]] = await pool.query("SELECT smtp_host, smtp_port, smtp_user, smtp_pass, smtp_from FROM platform_settings WHERE id=1");
  if (!s?.smtp_host) {
    console.log(`[dev] ${copy.label} OTP for ${to}: ${otp}`);
    return;
  }
  const mailer = nodemailer.createTransport({
    host: s.smtp_host,
    port: s.smtp_port || 587,
    secure: s.smtp_port === 465,
    auth: s.smtp_user ? { user: s.smtp_user, pass: s.smtp_pass } : undefined,
  });
  await mailer.sendMail({
    from: s.smtp_from || `Flowdesk <${s.smtp_user || "no-reply@flowdesk.io"}>`,
    to,
    subject: copy.subject,
    text: `${copy.body} is ${otp}. It expires in 10 minutes. If you didn't request this, you can ignore this email.`,
  });
}

// ---- Google Calendar OAuth — each user connects their own Google account;
// GOOGLE_CLIENT_ID/SECRET is one app-level registration shared by everyone.
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET;
const GOOGLE_REDIRECT_URI = process.env.GOOGLE_REDIRECT_URI;
const GOOGLE_SCOPE = "https://www.googleapis.com/auth/calendar.events";
const GOOGLE_CALENDAR_TZ = "Asia/Jakarta"; // ponytail: single hardcoded tz, matches the seeded demo data's locale

// Returns a live access token for this user, refreshing it if expired. Null if never connected.
async function getGoogleAccessToken(userId) {
  const [[u]] = await pool.query(
    "SELECT google_access_token, google_refresh_token, google_token_expiry FROM users WHERE id=?", [userId]
  );
  if (!u?.google_refresh_token) return null;
  if (u.google_access_token && new Date(u.google_token_expiry) > new Date(Date.now() + 60_000)) return u.google_access_token;
  const body = new URLSearchParams({
    refresh_token: u.google_refresh_token, client_id: GOOGLE_CLIENT_ID,
    client_secret: GOOGLE_CLIENT_SECRET, grant_type: "refresh_token",
  });
  const r = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body });
  const tok = await r.json();
  if (!r.ok) return null;
  const expiry = new Date(Date.now() + tok.expires_in * 1000);
  await pool.query("UPDATE users SET google_access_token=?, google_token_expiry=? WHERE id=?", [tok.access_token, expiry, userId]);
  return tok.access_token;
}

function signToken(user) {
  return jwt.sign({ sub: user.id, org_id: user.org_id, name: user.name, initials: user.initials, role: user.role }, JWT_SECRET, { expiresIn: TOKEN_TTL });
}
// Platform super users live above every tenant — their token carries no org_id
// and a `platform` claim instead of a role, so org-scoped routes (which key off
// req.user.orgId / ROLE_PERMS[role]) naturally return nothing / forbidden for them.
function signPlatformToken(pu) {
  return jwt.sign({ sub: pu.id, platform: true, name: pu.name }, JWT_SECRET, { expiresIn: TOKEN_TTL });
}

function authenticate(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) return res.status(401).json({ error: "missing_token" });
  try {
    const payload = jwt.verify(header.slice(7), JWT_SECRET);
    req.user = { id: payload.sub, orgId: payload.org_id, name: payload.name, initials: payload.initials, role: payload.role, platform: !!payload.platform };
    next();
  } catch {
    res.status(401).json({ error: "invalid_token" });
  }
}
function requirePlatform(req, res, next) {
  if (!req.user.platform) return res.status(403).json({ error: "platform_only" });
  next();
}

// Coarse RBAC. Fine-grained "own row only" checks (the Rep case) are applied
// inline in each handler below — the MySQL equivalent of the Postgres RLS
// policies in the reference design, since MySQL has no native RLS.
const ROLE_PERMS = {
  admin: ["deals:write", "deals:delete", "leads:write", "studio:write", "calendar:write"],
  lead_sales: ["deals:write", "deals:delete", "leads:write", "studio:write", "calendar:write"],
  sales: ["deals:write", "leads:write", "calendar:write"],
};
function requirePermission(perm) {
  return (req, res, next) => {
    if (!ROLE_PERMS[req.user.role]?.includes(perm)) {
      return res.status(403).json({ error: "forbidden", required: perm });
    }
    next();
  };
}

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: "email and password are required" });
  // Company users first, then fall through to platform super users (separate table).
  const [[user]] = await pool.query(
    `SELECT u.id, u.org_id, u.name, u.initials, u.email, u.role, u.password_hash, o.status AS org_status
     FROM users u JOIN orgs o ON o.id = u.org_id WHERE u.email=? AND u.is_active=1`, [email]
  );
  if (user && user.password_hash && (await bcrypt.compare(password, user.password_hash))) {
    if (user.org_status === "suspended") return res.status(403).json({ error: "org_suspended" });
    return res.json({ token: signToken(user), user: { id: user.id, name: user.name, initials: user.initials, email: user.email, role: user.role } });
  }
  const [[pu]] = await pool.query(
    "SELECT id, name, email, password_hash FROM platform_users WHERE email=? AND is_active=1", [email]
  );
  if (pu && (await bcrypt.compare(password, pu.password_hash))) {
    return res.json({ token: signPlatformToken(pu), user: { id: pu.id, name: pu.name, email: pu.email, isPlatform: true } });
  }
  return res.status(401).json({ error: "invalid_credentials" });
});

// Step 1 of 2: stage the signup and email an OTP — the user row isn't created
// until verify-otp succeeds, so an unverified email never lands in `users`.
app.post("/api/auth/signup", authLimiter, async (req, res) => {
  const { name, email, password } = req.body;
  if (!name?.trim() || !email?.trim() || !password) {
    return res.status(400).json({ error: "name, email and password are required" });
  }
  if (password.length < 8) return res.status(400).json({ error: "password must be at least 8 characters" });
  const [[existing]] = await pool.query("SELECT id FROM users WHERE email=?", [email.trim()]);
  if (existing) return res.status(409).json({ error: "email_taken" });
  const password_hash = await bcrypt.hash(password, 10);
  const otp = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const otp_hash = await bcrypt.hash(otp, 10);
  const expires_at = new Date(Date.now() + OTP_TTL_MS);
  await pool.query(
    "INSERT INTO signup_otps (id, name, email, password_hash, otp_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    [crypto.randomUUID(), name.trim(), email.trim(), password_hash, otp_hash, expires_at]
  );
  await sendOtpEmail(email.trim(), otp, "signup").catch((err) => console.error("sendOtpEmail failed:", err.message));
  res.json({ message: "A verification code has been sent to your email." });
});

// Step 2 of 2: verify the OTP, then actually create the account and log in.
app.post("/api/auth/signup/verify-otp", otpLimiter, async (req, res) => {
  const { email, otp } = req.body;
  if (!email?.trim() || !otp?.trim()) return res.status(400).json({ error: "email and otp are required" });
  const [[pending]] = await pool.query(
    "SELECT id, name, password_hash, otp_hash, attempts, consumed, expires_at FROM signup_otps WHERE email=? ORDER BY created_at DESC LIMIT 1",
    [email.trim()]
  );
  if (!pending || pending.consumed || new Date(pending.expires_at) < new Date() || pending.attempts >= OTP_MAX_ATTEMPTS) {
    return res.status(400).json({ error: "invalid_or_expired_otp" });
  }
  const match = await bcrypt.compare(otp.trim(), pending.otp_hash);
  if (!match) {
    await pool.query("UPDATE signup_otps SET attempts=attempts+1 WHERE id=?", [pending.id]);
    return res.status(400).json({ error: "invalid_or_expired_otp" });
  }
  await pool.query("UPDATE signup_otps SET consumed=1 WHERE id=?", [pending.id]);
  // Someone could've registered this email in the gap between request-otp and verify-otp.
  const [[existing]] = await pool.query("SELECT id FROM users WHERE email=?", [email.trim()]);
  if (existing) return res.status(409).json({ error: "email_taken" });
  // Self-signup provisions a brand-new org (this is "sign up for your own
  // Flowdesk workspace", not joining an existing company) — the new user
  // becomes that org's admin, since they're its only member. Defaults to
  // Plus on a 14-day trial; the platform admin can change the plan later.
  const initials = pending.name.split(/\s+/).map((w) => w[0]).slice(0, 2).join("").toUpperCase();
  const orgId = crypto.randomUUID();
  const id = crypto.randomUUID();
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.query("INSERT INTO orgs (id, name, status) VALUES (?, ?, 'trial')", [orgId, `${pending.name}'s Company`]);
    const [[plusPlan]] = await conn.query("SELECT id FROM subscription_plans WHERE key_name='plus'");
    await conn.query(
      "INSERT INTO org_subscriptions (org_id, plan_id, billing_cycle, status, current_period_end) VALUES (?, ?, 'monthly', 'trialing', DATE_ADD(CURDATE(), INTERVAL 14 DAY))",
      [orgId, plusPlan.id]
    );
    await conn.query(
      "INSERT INTO users (id, org_id, name, initials, email, password_hash, role) VALUES (?, ?, ?, ?, ?, ?, 'admin')",
      [id, orgId, pending.name, initials, email.trim(), pending.password_hash]
    );
    await conn.commit();
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
  const user = { id, org_id: orgId, name: pending.name, initials, email: email.trim(), role: "admin" };
  res.status(201).json({ token: signToken(user), user: { id, name: pending.name, initials, email: email.trim(), role: "admin" } });
});

app.post("/api/auth/forgot-password", otpLimiter, async (req, res) => {
  const { email } = req.body;
  if (!email?.trim()) return res.status(400).json({ error: "email is required" });
  // ponytail: intentionally reveals whether the email is registered (product
  // decision, not an oversight) — this makes the endpoint a user-enumeration
  // oracle. Restore the generic response if that tradeoff ever matters more
  // than the UX of an explicit "email not found" message.
  const [[user]] = await pool.query("SELECT id FROM users WHERE email=? AND is_active=1", [email.trim()]);
  if (!user) return res.status(404).json({ error: "email_not_registered" });
  const otp = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const otp_hash = await bcrypt.hash(otp, 10);
  const expires_at = new Date(Date.now() + OTP_TTL_MS);
  await pool.query(
    "INSERT INTO password_resets (id, user_id, otp_hash, expires_at) VALUES (?, ?, ?, ?)",
    [crypto.randomUUID(), user.id, otp_hash, expires_at]
  );
  await sendOtpEmail(email.trim(), otp).catch((err) => console.error("sendOtpEmail failed:", err.message));
  res.json({ message: "A reset code has been sent to your email." });
});

app.post("/api/auth/verify-otp", otpLimiter, async (req, res) => {
  const { email, otp } = req.body;
  if (!email?.trim() || !otp?.trim()) return res.status(400).json({ error: "email and otp are required" });
  const [[user]] = await pool.query("SELECT id FROM users WHERE email=? AND is_active=1", [email.trim()]);
  if (!user) return res.status(400).json({ error: "invalid_or_expired_otp" });
  const [[reset]] = await pool.query(
    "SELECT id, otp_hash, attempts, consumed, expires_at FROM password_resets WHERE user_id=? ORDER BY created_at DESC LIMIT 1",
    [user.id]
  );
  if (!reset || reset.consumed || new Date(reset.expires_at) < new Date() || reset.attempts >= OTP_MAX_ATTEMPTS) {
    return res.status(400).json({ error: "invalid_or_expired_otp" });
  }
  const match = await bcrypt.compare(otp.trim(), reset.otp_hash);
  if (!match) {
    await pool.query("UPDATE password_resets SET attempts=attempts+1 WHERE id=?", [reset.id]);
    return res.status(400).json({ error: "invalid_or_expired_otp" });
  }
  // Single-use: this OTP can't be replayed even if the reset step never happens.
  await pool.query("UPDATE password_resets SET consumed=1 WHERE id=?", [reset.id]);
  const resetToken = jwt.sign({ sub: user.id, purpose: "password_reset" }, JWT_SECRET, { expiresIn: RESET_TOKEN_TTL });
  res.json({ resetToken });
});

app.post("/api/auth/reset-password", otpLimiter, async (req, res) => {
  const { resetToken, password } = req.body;
  if (!resetToken || !password) return res.status(400).json({ error: "resetToken and password are required" });
  if (password.length < 8) return res.status(400).json({ error: "password must be at least 8 characters" });
  let payload;
  try {
    payload = jwt.verify(resetToken, JWT_SECRET);
  } catch {
    return res.status(401).json({ error: "invalid_or_expired_reset_token" });
  }
  if (payload.purpose !== "password_reset") return res.status(401).json({ error: "invalid_or_expired_reset_token" });
  const password_hash = await bcrypt.hash(password, 10);
  await pool.query("UPDATE users SET password_hash=? WHERE id=?", [password_hash, payload.sub]);
  res.json({ message: "Password updated — sign in with your new password." });
});

app.get("/api/auth/me", authenticate, (req, res) => res.json({ ...req.user, isPlatform: req.user.platform }));

// Public intake — no token, since the caller is a website form / email parser /
// external system, not a logged-in user. ponytail: no shared-secret/rate-limit
// guard; add one before this is reachable from the real internet.
app.post("/api/leads/intake", async (req, res) => {
  const { org_id, name, company, email, country, source, score } = req.body;
  if (!org_id || !name || !company) return res.status(400).json({ error: "org_id, name and company are required" });
  const src = ["website", "email", "api"].includes(source) ? source : "api";
  const s = Math.max(0, Math.min(100, Number(score) || 50));
  const tier = s >= 75 ? "Hot" : s >= 45 ? "Warm" : "Cold";
  const conn = await pool.getConnection();
  try {
    const [[org]] = await conn.query("SELECT id FROM orgs WHERE id=?", [org_id]);
    if (!org) return res.status(400).json({ error: "unknown org_id" });
    const companyId = await findOrCreateCompany(conn, org_id, company);
    // ponytail: no assignment_rules matching (region/criteria) — every intake
    // lead just falls to the first active rep in that org, so it's always
    // convertible (deals.owner_id is NOT NULL). Real rule matching if routing matters.
    const [[fallbackRep]] = await conn.query("SELECT id FROM users WHERE org_id=? AND role='sales' AND is_active=1 ORDER BY name LIMIT 1", [org_id]);
    const id = crypto.randomUUID();
    await conn.query(
      "INSERT INTO leads (id, org_id, company_id, full_name, email, country, source, score, tier, assignee_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
      [id, org_id, companyId, name, email || null, country || null, src, s, tier, fallbackRep?.id || null]
    );
    res.status(201).json({ id });
  } finally {
    conn.release();
  }
});

// Google OAuth connect/callback are hit by a real browser redirect (not fetch),
// so they can't carry an Authorization header — the JWT rides in the query
// string / signed `state` instead. Both must stay ahead of the auth gate below.
app.get("/api/google/connect", (req, res) => {
  let uid;
  try { uid = jwt.verify(req.query.token, JWT_SECRET).sub; } catch { return res.status(401).send("invalid or expired session — go back and reload Flowdesk"); }
  const state = jwt.sign({ uid }, JWT_SECRET, { expiresIn: "10m" });
  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.searchParams.set("client_id", GOOGLE_CLIENT_ID);
  url.searchParams.set("redirect_uri", GOOGLE_REDIRECT_URI);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", GOOGLE_SCOPE);
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("prompt", "consent"); // force a refresh_token every time — simplest for dev re-testing
  url.searchParams.set("state", state);
  res.redirect(url.toString());
});

app.get("/api/google/callback", async (req, res) => {
  const { code, state, error } = req.query;
  if (error) return res.status(400).send(`Google said: ${error}`);
  let uid;
  try { uid = jwt.verify(state, JWT_SECRET).uid; } catch { return res.status(400).send("invalid or expired state — try connecting again"); }
  const body = new URLSearchParams({
    code, client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET,
    redirect_uri: GOOGLE_REDIRECT_URI, grant_type: "authorization_code",
  });
  const r = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body });
  const tok = await r.json();
  if (!r.ok) return res.status(500).send("Google token exchange failed: " + JSON.stringify(tok));
  const expiry = new Date(Date.now() + tok.expires_in * 1000);
  await pool.query(
    "UPDATE users SET google_access_token=?, google_refresh_token=COALESCE(?, google_refresh_token), google_token_expiry=? WHERE id=?",
    [tok.access_token, tok.refresh_token || null, expiry, uid]
  );
  res.redirect(`${process.env.FRONTEND_URL || "http://localhost:5183"}/#calendar?google=connected`);
});

// Public pricing — the landing page (pre-login) reads plan cards from here.
app.get("/api/plans", async (_req, res) => {
  const [rows] = await pool.query(
    "SELECT key_name AS `key`, name, price_monthly_cents, price_yearly_cents, seat_limit, features FROM subscription_plans WHERE is_active=1 ORDER BY price_monthly_cents IS NULL, price_monthly_cents"
  );
  res.json(rows);
});

// Everything under /api/* from here down requires a valid token.
app.use("/api", authenticate);

// What the current org is subscribed to — drives nav gating (Plus hides Reports/Studio).
app.get("/api/org/plan", async (req, res) => {
  const [[row]] = await pool.query(
    `SELECT sp.key_name AS \`key\`, sp.name, os.billing_cycle, os.status, sp.features
     FROM org_subscriptions os JOIN subscription_plans sp ON sp.id = os.plan_id
     WHERE os.org_id=?`,
    [req.user.orgId]
  );
  if (!row) return res.status(404).json({ error: "no_subscription" });
  res.json(row);
});

// ---- platform console (cross-tenant super user) ----
// Every route here is requirePlatform, so a company admin (org token, no
// `platform` claim) gets 403 — the security boundary, not the hidden UI.

app.get("/api/platform/orgs", requirePlatform, async (_req, res) => {
  const [rows] = await pool.query(`
    SELECT o.id, o.name, o.industry, o.country, o.status, o.created_at,
           sp.key_name AS plan_key, sp.name AS plan_name, os.billing_cycle, os.status AS sub_status,
           (SELECT COUNT(*) FROM users u WHERE u.org_id=o.id) AS seats
    FROM orgs o
    LEFT JOIN org_subscriptions os ON os.org_id = o.id
    LEFT JOIN subscription_plans sp ON sp.id = os.plan_id
    ORDER BY o.created_at`);
  res.json(rows);
});

// Change an org's plan and/or suspend/reactivate it.
app.patch("/api/platform/orgs/:id", requirePlatform, async (req, res) => {
  const { plan_key, status } = req.body;
  if (status && !["active", "suspended", "trial"].includes(status)) return res.status(400).json({ error: "bad status" });
  if (status) await pool.query("UPDATE orgs SET status=? WHERE id=?", [status, req.params.id]);
  if (plan_key) {
    const [[plan]] = await pool.query("SELECT id FROM subscription_plans WHERE key_name=?", [plan_key]);
    if (!plan) return res.status(400).json({ error: "unknown plan" });
    await pool.query("UPDATE org_subscriptions SET plan_id=? WHERE org_id=?", [plan.id, req.params.id]);
  }
  res.status(204).end();
});

app.get("/api/platform/invoices", requirePlatform, async (_req, res) => {
  const [rows] = await pool.query(`
    SELECT i.id, o.name AS org, i.amount_cents, i.status, i.issued_at, i.paid_at
    FROM invoices i JOIN orgs o ON o.id = i.org_id ORDER BY i.issued_at DESC`);
  res.json(rows);
});

app.get("/api/platform/plans", requirePlatform, async (_req, res) => {
  const [rows] = await pool.query("SELECT key_name AS `key`, name FROM subscription_plans WHERE is_active=1 ORDER BY price_monthly_cents IS NULL, price_monthly_cents");
  res.json(rows);
});

// SMTP config for OTP emails. The password is write-only — GET reports only
// whether one is set (same pattern as google_refresh_token IS NOT NULL elsewhere).
app.get("/api/platform/settings", requirePlatform, async (_req, res) => {
  const [[s]] = await pool.query("SELECT smtp_host, smtp_port, smtp_user, smtp_from, smtp_pass IS NOT NULL AND smtp_pass != '' AS has_password FROM platform_settings WHERE id=1");
  res.json({ ...s, has_password: !!s.has_password });
});

app.patch("/api/platform/settings", requirePlatform, async (req, res) => {
  const { smtp_host, smtp_port, smtp_user, smtp_pass, smtp_from } = req.body;
  const sets = ["smtp_host=?", "smtp_port=?", "smtp_user=?", "smtp_from=?"];
  const vals = [smtp_host || null, smtp_port || 587, smtp_user || null, smtp_from || null];
  // Blank password field means "leave it as is" — only overwrite when a new value is actually typed.
  if (smtp_pass) { sets.push("smtp_pass=?"); vals.push(smtp_pass); }
  await pool.query(`UPDATE platform_settings SET ${sets.join(", ")} WHERE id=1`, vals);
  res.status(204).end();
});

// ---- helpers ----

const STAGES = [
  { id: 1, key: "new" }, { id: 2, key: "qualified" }, { id: 3, key: "proposal" },
  { id: 4, key: "negotiation" }, { id: 5, key: "won" },
];
const stageIdToKey = (id) => STAGES.find((s) => s.id === id)?.key;
const stageKeyToId = (key) => STAGES.find((s) => s.key === key)?.id;

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const formatShortDate = (dateStr) => {
  if (!dateStr) return "";
  const [, m, d] = dateStr.split("-").map(Number);
  return `${MONTHS[m - 1]} ${d}`;
};
// ponytail: "today" is hardcoded to match the design's fixed demo date (Tue Jul 21
// 2026) instead of reading the server clock — this whole dataset is seeded demo
// data pinned to that date. Swap for `new Date()` once the data is real.
const TODAY = "2026-07-21";
const formatWhen = (dtStr) => {
  const [datePart, timePart] = dtStr.split(" ");
  const hhmm = timePart.slice(0, 5);
  if (datePart === TODAY) return `Today · ${hhmm}`;
  const dow = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][new Date(datePart + "T00:00:00Z").getUTCDay()];
  return `${dow} · ${hhmm}`;
};
const formatDateTime = (dtStr) => {
  const [datePart, timePart] = dtStr.split(" ");
  const [, m, d] = datePart.split("-").map(Number);
  return `${MONTHS[m - 1]} ${d} · ${timePart.slice(0, 5)}`;
};

const dealRowToDTO = (r) => ({
  id: r.id, company: r.company, contact: r.contact, email: r.email,
  value: r.value_cents / 100, stage: stageIdToKey(r.stage_id), owner: r.owner_id,
  tag: r.tag, activity: r.next_step, date: formatShortDate(r.expected_close),
  customValues: r.custom_values || {},
});
const DEAL_SELECT = `
  SELECT d.id, c.name AS company, ct.full_name AS contact, ct.email,
         d.value_cents, d.stage_id, d.owner_id, d.tag, d.next_step, d.expected_close,
         (SELECT JSON_OBJECTAGG(field_id, value) FROM custom_field_values WHERE entity='deal' AND record_id=d.id) AS custom_values
  FROM deals d
  JOIN companies c ON c.id = d.company_id
  LEFT JOIN contacts ct ON ct.id = d.contact_id
`;

// Shared by POST/PATCH /api/deals and POST /api/custom-field-values — upserts
// one row per {field_id: value}, keyed on custom_field_values' UNIQUE(field_id, record_id).
async function saveCustomValues(queryable, entity, recordId, values) {
  if (!values) return;
  for (const [fieldId, v] of Object.entries(values)) {
    if (v === "" || v == null) continue;
    await queryable.query(
      `INSERT INTO custom_field_values (id, field_id, entity, record_id, value) VALUES (?,?,?,?,?)
       ON DUPLICATE KEY UPDATE value = VALUES(value)`,
      [crypto.randomUUID(), fieldId, entity, recordId, JSON.stringify(v)]
    );
  }
}

// ---- owners ----

app.get("/api/owners", async (req, res) => {
  const [rows] = await pool.query("SELECT id, name, initials FROM users WHERE org_id=? ORDER BY name", [req.user.orgId]);
  res.json(rows);
});

// ---- deals ----

app.get("/api/deals", async (req, res) => {
  // Every role only ever sees their own org; a Rep is further scoped to their own deals.
  const scoped = req.user.role === "sales";
  const [rows] = await pool.query(
    `${DEAL_SELECT} WHERE d.org_id=? ${scoped ? "AND d.owner_id=?" : ""} ORDER BY d.created_at`,
    scoped ? [req.user.orgId, req.user.id] : [req.user.orgId]
  );
  res.json(rows.map(dealRowToDTO));
});

async function findOrCreateCompany(conn, orgId, name) {
  const [[existing]] = await conn.query("SELECT id FROM companies WHERE org_id=? AND name=?", [orgId, name]);
  if (existing) return existing.id;
  const id = crypto.randomUUID();
  await conn.query("INSERT INTO companies (id, org_id, name) VALUES (?,?,?)", [id, orgId, name]);
  return id;
}
async function findOrCreateContact(conn, orgId, companyId, fullName, email) {
  if (!fullName) return null;
  const [[existing]] = await conn.query("SELECT id FROM contacts WHERE org_id=? AND full_name=? AND company_id=?", [orgId, fullName, companyId]);
  if (existing) return existing.id;
  const id = crypto.randomUUID();
  await conn.query("INSERT INTO contacts (id, org_id, company_id, full_name, email) VALUES (?,?,?,?,?)", [id, orgId, companyId, fullName, email || null]);
  return id;
}

app.post("/api/deals", requirePermission("deals:write"), async (req, res) => {
  const { company, contact, email, value, owner, tag, stage, customValues } = req.body;
  if (!company || !owner) return res.status(400).json({ error: "company and owner are required" });
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const companyId = await findOrCreateCompany(conn, req.user.orgId, company);
    const contactId = await findOrCreateContact(conn, req.user.orgId, companyId, contact, email);

    const dealId = crypto.randomUUID();
    await conn.query(
      `INSERT INTO deals (id, org_id, company_id, contact_id, owner_id, stage_id, tag, value_cents, expected_close, next_step)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, DATE_ADD(CURDATE(), INTERVAL 14 DAY), 'Discovery')`,
      [dealId, req.user.orgId, companyId, contactId, owner, stageKeyToId(stage) || 1, tag || null, Math.round((Number(value) || 0) * 100)]
    );
    await saveCustomValues(conn, "deal", dealId, customValues);
    await conn.commit();

    const [rows] = await pool.query(`${DEAL_SELECT} WHERE d.id=?`, [dealId]);
    res.json(dealRowToDTO(rows[0]));
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.patch("/api/deals/:id", requirePermission("deals:write"), async (req, res) => {
  const { stage, activity, company, contact, email, value, tag, owner, customValues } = req.body;
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const sets = [];
    const vals = [];
    if (stage) { sets.push("stage_id=?"); vals.push(stageKeyToId(stage)); }
    if (activity) { sets.push("next_step=?"); vals.push(activity); }
    if (tag !== undefined) { sets.push("tag=?"); vals.push(tag); }
    if (value !== undefined && value !== "") { sets.push("value_cents=?"); vals.push(Math.round(Number(value) * 100)); }
    if (owner) { sets.push("owner_id=?"); vals.push(owner); }
    if (company) {
      const companyId = await findOrCreateCompany(conn, req.user.orgId, company);
      sets.push("company_id=?"); vals.push(companyId);
      if (contact) {
        const contactId = await findOrCreateContact(conn, req.user.orgId, companyId, contact, email);
        sets.push("contact_id=?"); vals.push(contactId);
      }
    }
    if (!sets.length) { await conn.rollback(); return res.status(400).json({ error: "nothing to update" }); }
    vals.push(req.params.id, req.user.orgId);
    // Row-level scope: a Rep may only update deals they own — the app-code
    // equivalent of the reference design's Postgres RLS policy. org_id is
    // scoped for every role, not just Rep — otherwise any employee could
    // guess/reuse another tenant's deal id.
    const scoped = req.user.role === "sales";
    let sql = `UPDATE deals SET ${sets.join(", ")} WHERE id=? AND org_id=?`;
    if (scoped) { sql += " AND owner_id=?"; vals.push(req.user.id); }
    const [result] = await conn.query(sql, vals);
    if (result.affectedRows === 0) {
      await conn.rollback();
      return res.status(scoped ? 403 : 404).json({ error: scoped ? "forbidden_row" : "deal not found" });
    }
    await saveCustomValues(conn, "deal", req.params.id, customValues);
    await conn.commit();

    const [rows] = await pool.query(`${DEAL_SELECT} WHERE d.id=?`, [req.params.id]);
    if (!rows[0]) return res.status(404).json({ error: "deal not found" });
    res.json(dealRowToDTO(rows[0]));
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.delete("/api/deals/:id", requirePermission("deals:delete"), async (req, res) => {
  try {
    const [result] = await pool.query("DELETE FROM deals WHERE id=? AND org_id=?", [req.params.id, req.user.orgId]);
    if (result.affectedRows === 0) return res.status(404).json({ error: "deal not found" });
    res.status(204).end();
  } catch {
    // FK from leads.converted_deal_id or calendar_events.deal_id blocks the delete
    res.status(409).json({ error: "Can't delete — this deal is still referenced elsewhere (a converted lead or calendar event)." });
  }
});

// ---- deal chatter (notes) ----

app.get("/api/deal-notes", async (req, res) => {
  const [rows] = await pool.query("SELECT deal_id, icon, text, created_at FROM deal_notes WHERE org_id=? ORDER BY created_at DESC", [req.user.orgId]);
  const grouped = {};
  for (const r of rows) {
    (grouped[r.deal_id] ??= []).push({ icon: r.icon, text: r.text, time: formatDateTime(r.created_at) });
  }
  res.json(grouped);
});

app.post("/api/deals/:id/notes", requirePermission("deals:write"), async (req, res) => {
  const { icon, text } = req.body;
  const id = crypto.randomUUID();
  await pool.query("INSERT INTO deal_notes (id, org_id, deal_id, icon, text) VALUES (?,?,?,?,?)", [id, req.user.orgId, req.params.id, icon, text]);
  res.json({ icon, text, time: "just now" });
});

// ---- leads ----

app.get("/api/leads", async (req, res) => {
  const scoped = req.user.role === "sales";
  const [rows] = await pool.query(`
    SELECT l.id, l.full_name AS name, l.title, c.name AS company, l.country, l.source, l.score,
           l.assignee_id, ar.name AS rule_name,
           (SELECT GROUP_CONCAT(CONCAT(factor,' +',points) ORDER BY id SEPARATOR ' · ')
              FROM lead_score_components WHERE lead_id=l.id) AS breakdown,
           (SELECT JSON_OBJECTAGG(field_id, value) FROM custom_field_values WHERE entity='lead' AND record_id=l.id) AS custom_values
    FROM leads l
    JOIN companies c ON c.id = l.company_id
    LEFT JOIN assignment_rules ar ON ar.id = l.assignment_rule_id
    WHERE l.status = 'new' AND l.org_id=? ${scoped ? "AND l.assignee_id=?" : ""}
    ORDER BY l.created_at
  `, scoped ? [req.user.orgId, req.user.id] : [req.user.orgId]);
  res.json(rows.map((r) => ({
    id: r.id, name: r.name, title: r.title, company: r.company, country: r.country,
    source: r.source, score: r.score, breakdown: r.breakdown, owner: r.assignee_id, rule: r.rule_name,
    customValues: r.custom_values || {},
  })));
});

app.post("/api/leads/:id/convert", requirePermission("leads:write"), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [[lead]] = await conn.query("SELECT * FROM leads WHERE id=? AND org_id=?", [req.params.id, req.user.orgId]);
    if (!lead) { await conn.rollback(); return res.status(404).json({ error: "lead not found" }); }
    if (req.user.role === "sales" && lead.assignee_id !== req.user.id) {
      await conn.rollback();
      return res.status(403).json({ error: "forbidden_row" });
    }

    const [[existingContact]] = await conn.query("SELECT id FROM contacts WHERE org_id=? AND email=?", [req.user.orgId, lead.email]);
    let contactId = existingContact?.id;
    if (!contactId) {
      contactId = crypto.randomUUID();
      await conn.query(
        "INSERT INTO contacts (id, org_id, company_id, full_name, email, title) VALUES (?,?,?,?,?,?)",
        [contactId, req.user.orgId, lead.company_id, lead.full_name, lead.email, lead.title]
      );
    }

    const dealId = crypto.randomUUID();
    await conn.query(
      `INSERT INTO deals (id, org_id, company_id, contact_id, owner_id, stage_id, tag, value_cents, expected_close, next_step)
       VALUES (?, ?, ?, ?, ?, 1, 'Inbound', 1500000, DATE_ADD(CURDATE(), INTERVAL 9 DAY), 'Qualify lead')`,
      [dealId, req.user.orgId, lead.company_id, contactId, lead.assignee_id]
    );
    await conn.query("UPDATE leads SET status='converted', converted_deal_id=? WHERE id=?", [dealId, lead.id]);
    await conn.commit();

    const [rows] = await pool.query(`${DEAL_SELECT} WHERE d.id=?`, [dealId]);
    res.json(dealRowToDTO(rows[0]));
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

app.post("/api/leads/:id/disqualify", requirePermission("leads:write"), async (req, res) => {
  const scoped = req.user.role === "sales";
  const [result] = await pool.query(
    `UPDATE leads SET status='disqualified' WHERE id=? AND org_id=? ${scoped ? "AND assignee_id=?" : ""}`,
    scoped ? [req.params.id, req.user.orgId, req.user.id] : [req.params.id, req.user.orgId]
  );
  if (result.affectedRows === 0) return res.status(scoped ? 403 : 404).json({ error: scoped ? "forbidden_row" : "lead not found" });
  res.status(204).end();
});

// ---- studio: custom fields ----

app.get("/api/custom-fields", async (req, res) => {
  const [rows] = await pool.query(
    "SELECT id, label, field_type AS type FROM custom_field_defs WHERE entity='lead' AND org_id=? ORDER BY sort_order, created_at",
    [req.user.orgId]
  );
  res.json(rows);
});

app.post("/api/custom-fields", requirePermission("studio:write"), async (req, res) => {
  const { label, type } = req.body;
  const id = crypto.randomUUID();
  await pool.query("INSERT INTO custom_field_defs (id, org_id, entity, label, field_type) VALUES (?, ?, 'lead', ?, ?)", [id, req.user.orgId, label, type]);
  res.json({ id, label, type });
});

app.delete("/api/custom-fields/:id", requirePermission("studio:write"), async (req, res) => {
  await pool.query("DELETE FROM custom_field_defs WHERE id=? AND org_id=?", [req.params.id, req.user.orgId]);
  res.status(204).end();
});

// Sets values for a lead/deal's custom fields — used for inline edits (Leads
// table) that don't go through a bigger form submit like /api/deals does.
app.post("/api/custom-field-values", async (req, res) => {
  const { entity, record_id, values } = req.body;
  if (!entity || !record_id || !values) return res.status(400).json({ error: "entity, record_id and values are required" });
  const perm = entity === "deal" ? "deals:write" : "leads:write";
  if (!ROLE_PERMS[req.user.role]?.includes(perm)) return res.status(403).json({ error: "forbidden", required: perm });
  // Defense in depth: every field_id in `values` must belong to this org's custom_field_defs.
  const [owned] = await pool.query(
    `SELECT id FROM custom_field_defs WHERE org_id=? AND id IN (${Object.keys(values).map(() => "?").join(",") || "NULL"})`,
    [req.user.orgId, ...Object.keys(values)]
  );
  if (owned.length !== Object.keys(values).length) return res.status(403).json({ error: "forbidden" });
  await saveCustomValues(pool, entity, record_id, values);
  res.status(204).end();
});

// ---- studio: automation rules ----

app.get("/api/automation-rules", async (req, res) => {
  const [rows] = await pool.query(
    "SELECT id, field, operator AS op, value, action, icon, enabled FROM automation_rules WHERE org_id=? ORDER BY created_at",
    [req.user.orgId]
  );
  res.json(rows.map((r) => ({ ...r, enabled: !!r.enabled })));
});

app.post("/api/automation-rules", requirePermission("studio:write"), async (req, res) => {
  const { field, op, value, action, icon } = req.body;
  const id = crypto.randomUUID();
  await pool.query(
    "INSERT INTO automation_rules (id, org_id, field, operator, value, action, icon) VALUES (?,?,?,?,?,?,?)",
    [id, req.user.orgId, field, op, value, action, icon]
  );
  res.json({ id, field, op, value, action, icon, enabled: true });
});

app.patch("/api/automation-rules/:id", requirePermission("studio:write"), async (req, res) => {
  await pool.query("UPDATE automation_rules SET enabled=? WHERE id=? AND org_id=?", [!!req.body.enabled, req.params.id, req.user.orgId]);
  res.status(204).end();
});

app.delete("/api/automation-rules/:id", requirePermission("studio:write"), async (req, res) => {
  await pool.query("DELETE FROM automation_rules WHERE id=? AND org_id=?", [req.params.id, req.user.orgId]);
  res.status(204).end();
});

// ---- dashboard: upcoming activities ----

const TYPE_ICON = { call: "ph-phone-call", meeting: "ph-video-camera", email: "ph-envelope-simple", task: "ph-file-text" };

app.get("/api/activities", async (req, res) => {
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 5, 1), 50);
  const [rows] = await pool.query(
    `SELECT a.type, a.title, a.due_at, c.name AS company
     FROM activities a
     JOIN deals d ON d.id = a.deal_id
     JOIN companies c ON c.id = d.company_id
     WHERE a.completed_at IS NULL AND a.org_id=?
     ORDER BY a.due_at
     LIMIT ${limit}`,
    [req.user.orgId]
  );
  res.json(rows.map((r) => ({ icon: TYPE_ICON[r.type] || "ph-clock", title: r.title, company: r.company, when: formatWhen(r.due_at) })));
});

// ---- calendar ----

app.get("/api/calendar-events", async (req, res) => {
  const [rows] = await pool.query("SELECT id, title, starts_at, ends_at FROM calendar_events WHERE org_id=? ORDER BY starts_at", [req.user.orgId]);
  res.json(rows);
});

app.post("/api/calendar-events", requirePermission("calendar:write"), async (req, res) => {
  const { title, starts_at, ends_at } = req.body;
  if (!title || !starts_at || !ends_at) return res.status(400).json({ error: "title, starts_at, ends_at are required" });
  const id = crypto.randomUUID();
  let externalId = null;
  const accessToken = await getGoogleAccessToken(req.user.id);
  if (accessToken) {
    const gr = await fetch("https://www.googleapis.com/calendar/v3/calendars/primary/events", {
      method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        summary: title,
        start: { dateTime: starts_at.replace(" ", "T"), timeZone: GOOGLE_CALENDAR_TZ },
        end: { dateTime: ends_at.replace(" ", "T"), timeZone: GOOGLE_CALENDAR_TZ },
      }),
    });
    const gEvent = await gr.json();
    if (gr.ok) externalId = gEvent.id; // push failure isn't fatal — event still saves locally
  }
  await pool.query(
    "INSERT INTO calendar_events (id, org_id, owner_id, title, starts_at, ends_at, external_source, external_id) VALUES (?,?,?,?,?,?,?,?)",
    [id, req.user.orgId, req.user.id, title, starts_at, ends_at, externalId ? "google" : null, externalId]
  );
  res.json({ id, title, starts_at, ends_at });
});

app.delete("/api/calendar-events/:id", requirePermission("calendar:write"), async (req, res) => {
  const [[ev]] = await pool.query("SELECT owner_id, external_id FROM calendar_events WHERE id=? AND org_id=?", [req.params.id, req.user.orgId]);
  if (!ev) return res.status(404).json({ error: "event not found" });
  if (ev.external_id) {
    const accessToken = await getGoogleAccessToken(ev.owner_id);
    if (accessToken) {
      await fetch(`https://www.googleapis.com/calendar/v3/calendars/primary/events/${ev.external_id}`, {
        method: "DELETE", headers: { Authorization: `Bearer ${accessToken}` },
      }).catch(() => {});
    }
  }
  await pool.query("DELETE FROM calendar_events WHERE id=? AND org_id=?", [req.params.id, req.user.orgId]);
  res.status(204).end();
});

// ---- google calendar: connection status + manual pull sync ----
// ponytail: no push subscription/webhook (needs a public HTTPS URL Google can
// reach — localhost doesn't have one) and no auto-poll loop — "Sync now" is
// the lazy correct version. Swap for a scheduled poll once this is deployed
// somewhere with a real domain.

app.get("/api/google/status", async (req, res) => {
  const [[u]] = await pool.query("SELECT google_refresh_token IS NOT NULL AS connected FROM users WHERE id=?", [req.user.id]);
  res.json({ connected: !!u?.connected });
});

app.post("/api/google/sync", async (req, res) => {
  const accessToken = await getGoogleAccessToken(req.user.id);
  if (!accessToken) return res.status(400).json({ error: "google_not_connected" });
  const timeMin = new Date().toISOString();
  const timeMax = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  const url = `https://www.googleapis.com/calendar/v3/calendars/primary/events?timeMin=${timeMin}&timeMax=${timeMax}&singleEvents=true`;
  const gr = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  const data = await gr.json();
  if (!gr.ok) return res.status(500).json({ error: "google_fetch_failed" });
  let imported = 0;
  for (const ev of data.items || []) {
    if (!ev.start?.dateTime || !ev.end?.dateTime) continue; // ponytail: skip all-day events, this calendar only models timed slots
    try {
      await pool.query(
        "INSERT INTO calendar_events (id, org_id, owner_id, title, starts_at, ends_at, external_source, external_id) VALUES (?,?,?,?,?,?,'google',?)",
        [crypto.randomUUID(), req.user.orgId, req.user.id, ev.summary || "(untitled)", ev.start.dateTime.slice(0, 19).replace("T", " "), ev.end.dateTime.slice(0, 19).replace("T", " "), ev.id]
      );
      imported++;
    } catch {
      // UNIQUE(external_source, external_id) — already imported from a previous sync, skip.
    }
  }
  res.json({ imported });
});

const port = process.env.PORT || 4000;
app.listen(port, () => console.log(`backend listening on ${port}`));
