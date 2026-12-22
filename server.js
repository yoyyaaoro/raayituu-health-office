require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const app = express();
const db = new sqlite3.Database(process.env.DB_PATH || "./data.sqlite");
const PORT = process.env.PORT || 10000;

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("Set SESSION_SECRET to a random string of at least 32 characters.");
}
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD) {
  throw new Error("Set ADMIN_USERNAME and ADMIN_PASSWORD in Render environment variables.");
}

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('superadmin','staff')),
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  db.get("SELECT id FROM users WHERE username = ?", [process.env.ADMIN_USERNAME], (err, row) => {
    if (err) throw err;
    if (!row) db.run("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
      [process.env.ADMIN_USERNAME, bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12), "superadmin"]);
  });
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: process.env.DATA_DIR || "." }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

function loggedIn(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "Login required" });
  next();
}
function superAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== "superadmin") return res.status(403).json({ error: "Super Admin only" });
  next();
}

app.post("/api/login", (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  db.get("SELECT id,username,password_hash,role FROM users WHERE username = ?", [username], (err, user) => {
    if (err) return res.status(500).json({ error: "Server error" });
    if (!user || !bcrypt.compareSync(password, user.password_hash)) return res.status(401).json({ error: "Username or password is incorrect" });
    req.session.regenerate((e) => {
      if (e) return res.status(500).json({ error: "Session error" });
      req.session.user = { id: user.id, username: user.username, role: user.role };
      res.json({ username: user.username, role: user.role });
    });
  });
});
app.get("/api/me", loggedIn, (req, res) => res.json(req.session.user));
app.post("/api/logout", loggedIn, (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.get("/api/announcements", (req, res) => {
  db.all("SELECT id,title,body,updated_at FROM announcements ORDER BY id DESC", [], (e, rows) =>
    e ? res.status(500).json({ error: "Server error" }) : res.json(rows));
});
app.post("/api/announcements", loggedIn, (req, res) => {
  const title = String(req.body.title || "").trim().slice(0, 150);
  const body = String(req.body.body || "").trim().slice(0, 5000);
  if (!title || !body) return res.status(400).json({ error: "Title and body are required" });
  db.run("INSERT INTO announcements(title,body) VALUES(?,?)", [title, body], function(e) {
    if (e) return res.status(500).json({ error: "Server error" });
    res.json({ id: this.lastID });
  });
});
app.delete("/api/announcements/:id", loggedIn, (req, res) => {
  db.run("DELETE FROM announcements WHERE id = ?", [Number(req.params.id)], function(e) {
    if (e) return res.status(500).json({ error: "Server error" });
    res.json({ deleted: this.changes });
  });
});
app.get("/api/staff", superAdmin, (req, res) => {
  db.all("SELECT id,username,role,created_at FROM users ORDER BY id", [], (e, rows) =>
    e ? res.status(500).json({ error: "Server error" }) : res.json(rows));
});
app.post("/api/staff", superAdmin, (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!/^[a-zA-Z0-9_.-]{3,40}$/.test(username) || password.length < 12)
    return res.status(400).json({ error: "Username must be 3-40 characters; password must be at least 12 characters." });
  const hash = bcrypt.hashSync(password, 12);
  db.run("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)", [username, hash, "staff"], function(e) {
    if (e) return res.status(409).json({ error: "Username already exists or could not be created" });
    res.json({ id: this.lastID, username, role: "staff" });
  });
});
app.delete("/api/staff/:id", superAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (id === req.session.user.id) return res.status(400).json({ error: "You cannot delete your own account." });
  db.run("DELETE FROM users WHERE id = ? AND role = 'staff'", [id], function(e) {
    if (e) return res.status(500).json({ error: "Server error" });
    res.json({ deleted: this.changes });
  });
});

app.listen(PORT, () => console.log(`Server listening on ${PORT}`));
