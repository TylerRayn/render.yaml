require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === "production";
const dbFile = path.resolve(process.env.DATABASE_FILE || "./data/tylerraynfans.sqlite");
fs.mkdirSync(path.dirname(dbFile), { recursive: true });
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET to a random value of at least 32 characters in .env");
  process.exit(1);
}
if (process.env.TRUST_PROXY === "1") app.set("trust proxy", 1);

const db = new Database(dbFile);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL CHECK(type IN ('membership','booking','general')),
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  subject TEXT DEFAULT '',
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','in_progress','approved','declined','closed')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const hasAdmin = () => db.prepare("SELECT COUNT(*) AS n FROM admins").get().n > 0;

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"],
    scriptSrc: ["'self'"], imgSrc: ["'self'", "data:"], connectSrc: ["'self'"],
    objectSrc: ["'none'"], frameAncestors: ["'none'"]
  }
}}));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: path.dirname(dbFile) }),
  secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: isProduction, maxAge: 8 * 60 * 60 * 1000 }
}));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: "draft-7", legacyHeaders: false });
const submitLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 20, standardHeaders: "draft-7", legacyHeaders: false });

function requireAdmin(req, res, next) {
  if (!req.session.adminId) return res.status(401).json({ error: "Please sign in." });
  next();
}
function clean(value, max = 2000) {
  return String(value || "").trim().slice(0, max);
}
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }

app.get("/healthz", (req, res) => res.status(200).json({ ok: true }));
app.get("/api/setup/status", (req, res) => res.json({ setupRequired: !hasAdmin() }));
app.post("/api/setup", loginLimiter, async (req, res) => {
  if (hasAdmin()) return res.status(403).json({ error: "Initial setup has already been completed." });
  const email = clean(req.body.email, 254).toLowerCase();
  const password = String(req.body.password || "");
  if (!validEmail(email) || password.length < 12) {
    return res.status(400).json({ error: "Enter a valid email and a password of at least 12 characters." });
  }
  const hash = await bcrypt.hash(password, 12);
  try {
    const result = db.prepare("INSERT INTO admins (email,password_hash) VALUES (?,?)").run(email, hash);
    req.session.adminId = result.lastInsertRowid;
    req.session.adminEmail = email;
    res.json({ ok: true });
  } catch {
    res.status(409).json({ error: "An administrator already exists." });
  }
});
app.post("/api/login", loginLimiter, async (req, res) => {
  const email = clean(req.body.email, 254).toLowerCase();
  const password = String(req.body.password || "");
  const admin = db.prepare("SELECT * FROM admins WHERE email = ?").get(email);
  if (!admin || !(await bcrypt.compare(password, admin.password_hash))) {
    return res.status(401).json({ error: "Email or password is incorrect." });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Could not start a secure session." });
    req.session.adminId = admin.id;
    req.session.adminEmail = admin.email;
    res.json({ ok: true });
  });
});
app.post("/api/logout", requireAdmin, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/me", requireAdmin, (req, res) => res.json({ email: req.session.adminEmail }));

app.post("/api/requests", submitLimiter, (req, res) => {
  const type = ["membership","booking","general"].includes(req.body.type) ? req.body.type : "general";
  const name = clean(req.body.name, 120);
  const email = clean(req.body.email, 254).toLowerCase();
  const subject = clean(req.body.subject, 180);
  const message = clean(req.body.message, 4000);
  if (!name || !validEmail(email) || message.length < 5) {
    return res.status(400).json({ error: "Please provide your name, a valid email, and a message." });
  }
  const result = db.prepare("INSERT INTO requests (type,name,email,subject,message) VALUES (?,?,?,?,?)")
    .run(type, name, email, subject, message);
  res.status(201).json({ ok: true, reference: `TRF-${String(result.lastInsertRowid).padStart(6,"0")}` });
});

app.get("/api/requests", requireAdmin, (req, res) => {
  const rows = db.prepare("SELECT id,type,name,email,subject,message,status,created_at,updated_at FROM requests ORDER BY id DESC LIMIT 500").all();
  res.json(rows);
});
app.patch("/api/requests/:id", requireAdmin, (req, res) => {
  const status = clean(req.body.status, 30);
  if (!["new","in_progress","approved","declined","closed"].includes(status)) {
    return res.status(400).json({ error: "Invalid status." });
  }
  const result = db.prepare("UPDATE requests SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?")
    .run(status, Number(req.params.id));
  if (!result.changes) return res.status(404).json({ error: "Request not found." });
  res.json({ ok: true });
});
app.get("/api/stats", requireAdmin, (req, res) => {
  const total = db.prepare("SELECT COUNT(*) n FROM requests").get().n;
  const fresh = db.prepare("SELECT COUNT(*) n FROM requests WHERE status='new'").get().n;
  const members = db.prepare("SELECT COUNT(*) n FROM requests WHERE type='membership'").get().n;
  const bookings = db.prepare("SELECT COUNT(*) n FROM requests WHERE type='booking'").get().n;
  res.json({ total, fresh, members, bookings });
});

app.use(express.static(path.join(__dirname, "public")));
app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "public", "admin", "index.html")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, "0.0.0.0", () => console.log(`TylerRaynFans management server running on port ${PORT}`));
