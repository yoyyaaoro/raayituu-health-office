require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");
const ExcelJS = require("exceljs");
const { Document, Packer, Paragraph, HeadingLevel, Table, TableRow, TableCell, WidthType } = require("docx");

const app = express();app.set("trust proxy", 1);
const db = new sqlite3.Database(process.env.DB_PATH || "./data.sqlite");
const PORT = process.env.PORT || 10000;

const HEALTH_POSTS = [
  "Buufata Fayyaa Dhadachaa Baldhaa",
  "Buufata Fayyaa Adalaa",
  "Buufata Fayyaa Baradimtuu"
];

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("Set SESSION_SECRET to a random string of at least 32 characters.");
}
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD) {
  throw new Error("Set ADMIN_USERNAME and ADMIN_PASSWORD in Render environment variables.");
}

function run(sql, params = []) {
  return new Promise((resolve, reject) => db.run(sql, params, function (err) {
    if (err) reject(err); else resolve(this);
  }));
}
function get(sql, params = []) {
  return new Promise((resolve, reject) => db.get(sql, params, (err, row) => err ? reject(err) : resolve(row)));
}
function all(sql, params = []) {
  return new Promise((resolve, reject) => db.all(sql, params, (err, rows) => err ? reject(err) : resolve(rows)));
}

async function initialize() {
  await run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('superadmin','staff')),
    health_post TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  const columns = await all("PRAGMA table_info(users)");
  if (!columns.some(c => c.name === "health_post")) {
    await run("ALTER TABLE users ADD COLUMN health_post TEXT");
  }
  await run(`CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  await run(`CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    health_post TEXT NOT NULL,
    period_type TEXT NOT NULL CHECK(period_type IN ('Guyyaa','Torbee','Ji’a')),
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    service_count INTEGER NOT NULL DEFAULT 0,
    vaccination_count INTEGER NOT NULL DEFAULT 0,
    other_count INTEGER NOT NULL DEFAULT 0,
    notes TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
  const admin = await get("SELECT id FROM users WHERE username = ?", [process.env.ADMIN_USERNAME]);
  if (!admin) {
    await run("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
      [process.env.ADMIN_USERNAME, bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12), "superadmin"]);
  }
}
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
  if (!req.session.user) return res.status(401).json({ error: "Mee dura seeni." });
  next();
}
function superAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== "superadmin") return res.status(403).json({ error: "Super Admin qofaaf." });
  next();
}

app.post("/api/login", async (req, res) => {app.put("/api/reports/:id", loggedIn, async (req, res) => {
  const u = req.session.user;
  if (u.role !== "staff") {
    return res.status(403).json({ error: "Hojjetaa qofaaf." });
  }

  const id = Number(req.params.id);
  const periodType = String(req.body.period_type || "");
  const start = String(req.body.period_start || "");
  const end = String(req.body.period_end || "");
  const nums = ["service_count", "vaccination_count", "other_count"]
    .map(k => Number(req.body[k]));
  const notes = String(req.body.notes || "").trim().slice(0, 500);

  if (!Number.isSafeInteger(id) || id < 1 ||
      !["Guyyaa", "Torbee", "Ji’a"].includes(periodType) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(start) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(end) ||
      start > end ||
      nums.some(n => !Number.isSafeInteger(n) || n < 0 || n > 10000000)) {
    return res.status(400).json({ error: "Odeeffannoo sirreessi." });
  }

  try {
    const r = await run(
      `UPDATE reports SET period_type=?, period_start=?, period_end=?,
       service_count=?, vaccination_count=?, other_count=?, notes=?
       WHERE id=? AND user_id=?`,
      [periodType, start, end, nums[0], nums[1], nums[2], notes, id, u.id]
    );

    if (!r.changes) {
      return res.status(404).json({ error: "Gabaasni hin argamne." });
    }

    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Gabaasa sirreessuu hin dandeenye." });
  }
});
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");
    const user = await get("SELECT id,username,password_hash,role,health_post FROM users WHERE username = ?", [username]);
    if (!user || !bcrypt.compareSync(password, user.password_hash)) return res.status(401).json({ error: "Username ykn password sirrii miti." });
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: "Session error." });
      req.session.user = { id: user.id, username: user.username, role: user.role, health_post: user.health_post };
      res.json(req.session.user);
    });
  } catch { res.status(500).json({ error: "Server error." }); }
});
app.get("/api/me", loggedIn, (req, res) => res.json(req.session.user));
app.post("/api/logout", loggedIn, (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.get("/api/announcements", async (req, res) => {
  try { res.json(await all("SELECT id,title,body,updated_at FROM announcements ORDER BY id DESC")); }
  catch { res.status(500).json({ error: "Server error." }); }
});
app.post("/api/announcements", superAdmin, async (req, res) => {
  const title = String(req.body.title || "").trim().slice(0, 150);
  const body = String(req.body.body || "").trim().slice(0, 5000);
  if (!title || !body) return res.status(400).json({ error: "Mata-duree fi ergaan dirqama." });
  try { const r = await run("INSERT INTO announcements(title,body) VALUES(?,?)", [title, body]); res.json({ id: r.lastID }); }
  catch { res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/announcements/:id", superAdmin, async (req, res) => {
  try { const r = await run("DELETE FROM announcements WHERE id = ?", [Number(req.params.id)]); res.json({ deleted: r.changes }); }
  catch { res.status(500).json({ error: "Server error." }); }
});

app.get("/api/health-posts", loggedIn, (req, res) => res.json(HEALTH_POSTS));
app.get("/api/staff", superAdmin, async (req, res) => {
  try { res.json(await all("SELECT id,username,role,health_post,created_at FROM users ORDER BY id")); }
  catch { res.status(500).json({ error: "Server error." }); }
});
app.post("/api/staff", superAdmin, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const healthPost = String(req.body.health_post || "");
  if (!/^[a-zA-Z0-9_.-]{3,40}$/.test(username) || password.length < 12 || !HEALTH_POSTS.includes(healthPost)) {
    return res.status(400).json({ error: "Username (3-40), password (12+), fi buufata fayyaa sirrii filadhu." });
  }
  try {
    const r = await run("INSERT INTO users(username,password_hash,role,health_post) VALUES(?,?,?,?)",
      [username, bcrypt.hashSync(password, 12), "staff", healthPost]);
    res.json({ id: r.lastID, username, role: "staff", health_post: healthPost });
  } catch { res.status(409).json({ error: "Username kun duraan jira ykn account uumuu hin dandeenye." }); }
});
app.delete("/api/staff/:id", superAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (id === req.session.user.id) return res.status(400).json({ error: "Account kee ofii kee haquu hin dandeessu." });
  try { const r = await run("DELETE FROM users WHERE id = ? AND role = 'staff'", [id]); res.json({ deleted: r.changes }); }
  catch { res.status(500).json({ error: "Server error." }); }
});

app.post("/api/reports", loggedIn, async (req, res) => {
  const u = req.session.user;
  if (u.role !== "staff" || !HEALTH_POSTS.includes(u.health_post)) {
    return res.status(403).json({ error: "Account buufata fayyaa qofa gabaasa galchuu danda'a." });
  }
  const periodType = String(req.body.period_type || "");
  const start = String(req.body.period_start || "");
  const end = String(req.body.period_end || "");
  const nums = ["service_count", "vaccination_count", "other_count"].map(k => Number(req.body[k]));
  if (!["Guyyaa","Torbee","Ji’a"].includes(periodType) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) ||
      start > end || nums.some(n => !Number.isSafeInteger(n) || n < 0 || n > 10000000)) {
    return res.status(400).json({ error: "Guyyaa, gosa gabaasaa fi lakkoofsa sirriitti guuti." });
  }
  const notes = String(req.body.notes || "").trim().slice(0, 500);
  try {
    const r = await run(`INSERT INTO reports(user_id,health_post,period_type,period_start,period_end,service_count,vaccination_count,other_count,notes)
      VALUES(?,?,?,?,?,?,?,?,?)`, [u.id,u.health_post,periodType,start,end,nums[0],nums[1],nums[2],notes]);
    res.json({ id: r.lastID, ok: true });
  } catch { res.status(500).json({ error: "Gabaasa galchuu hin dandeenye." }); }
});
app.get("/api/reports", loggedIn, async (req, res) => {
  try {
    const sql = req.session.user.role === "superadmin"
      ? `SELECT id,health_post,period_type,period_start,period_end,service_count,vaccination_count,other_count,notes,created_at FROM reports ORDER BY period_start DESC,id DESC`
      : `SELECT id,health_post,period_type,period_start,period_end,service_count,vaccination_count,other_count,notes,created_at FROM reports WHERE user_id=? ORDER BY period_start DESC,id DESC`;
    const rows = req.session.user.role === "superadmin" ? await all(sql) : await all(sql,[req.session.user.id]);
    res.json(rows);
  } catch { res.status(500).json({ error: "Server error." }); }
});

 async function exportRows(req) {
  const rawIds = req.query.ids;

  if (!rawIds) {
    return await all(`SELECT health_post,period_type,period_start,period_end,
      service_count,vaccination_count,other_count,notes,created_at
      FROM reports ORDER BY period_start DESC,id DESC`);
  }

  const ids = String(rawIds).split(",").map(Number);

  if (ids.some(id => !Number.isSafeInteger(id) || id < 1)) {
    throw new Error("Filannoo sirrii miti.");
  }

  const marks = ids.map(() => "?").join(",");

  return await all(`SELECT health_post,period_type,period_start,period_end,
    service_count,vaccination_count,other_count,notes,created_at
    FROM reports WHERE id IN (${marks})
    ORDER BY period_start DESC,id DESC`, ids);
 }
  const rows = await all(`SELECT health_post,period_type,period_start,period_end,service_count,vaccination_count,other_count,notes,created_at
    FROM reports ORDER BY period_start DESC,id DESC`);
  return rows;
}
app.get("/api/export.xlsx", superAdmin, async (req, res) => {
  try {
    const rows = await exportRows(req);
    const wb = new ExcelJS.Workbook();
    const ws = wb.addWorksheet("Gabaasa");
    ws.columns = [
      { header: "Buufata Fayyaa", key: "health_post", width: 32 },
      { header: "Gosa Gabaasaa", key: "period_type", width: 16 },
      { header: "Guyyaa Jalqabaa", key: "period_start", width: 16 },
      { header: "Guyyaa Xumuraa", key: "period_end", width: 16 },
      { header: "Tajaajila Argatan", key: "service_count", width: 18 },
      { header: "Talaallii", key: "vaccination_count", width: 14 },
      { header: "Tajaajila Biroo", key: "other_count", width: 16 },
      { header: "Yaada", key: "notes", width: 30 },
      { header: "Yeroo Galmaa'e", key: "created_at", width: 22 }
    ];
    ws.addRows(rows);
    ws.getRow(1).font = { bold: true };
    ws.views = [{ state: "frozen", ySplit: 1 }];
    res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
    res.setHeader("Content-Disposition", 'attachment; filename="gabaasa-waajjira-fayyaa.xlsx"');
    await wb.xlsx.write(res); res.end();
  } catch { res.status(500).json({ error: "Excel qopheessuu hin dandeenye." }); }
});
app.get("/api/export.docx", superAdmin, async (req, res) => {
  try {
    const rows = await exportRows(req);
    const tableRows = [
      new TableRow({ children: ["Buufata Fayyaa","Gosa","Jalqaba","Xumura","Tajaajila","Talaallii","Biroo"].map(t =>
        new TableCell({ children: [new Paragraph({ text: t, bold: true })] })) }),
      ...rows.map(r => new TableRow({ children: [
        r.health_post,r.period_type,r.period_start,r.period_end,String(r.service_count),String(r.vaccination_count),String(r.other_count)
      ].map(t => new TableCell({ children: [new Paragraph(String(t))] })) }))
    ];
    const doc = new Document({ sections: [{ children: [
      new Paragraph({ text: "Waajjira Fayyaa Aanaa Raayituu", heading: HeadingLevel.HEADING_1 }),
      new Paragraph({ text: "Gabaasa Buufataalee Fayyaa" }),
      new Table({ rows: tableRows, width: { size: 100, type: WidthType.PERCENTAGE } }),
      new Paragraph({ text: "Hubachiisa: Odeeffannoon kun lakkoofsa waliigalaa qofa of keessaa qaba." })
    ] }] });
    const buffer = await Packer.toBuffer(doc);
    res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    res.setHeader("Content-Disposition", 'attachment; filename="gabaasa-waajjira-fayyaa.docx"');
    res.send(buffer);
  } catch { res.status(500).json({ error: "Word qopheessuu hin dandeenye." }); }
});

initialize().then(() => app.listen(PORT, () => console.log(`Server listening on ${PORT}`)))
  .catch(err => { console.error(err); process.exit(1); });
