require("dotenv").config();
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const readline = require("readline");

const username = process.env.ADMIN_USERNAME;
const password = process.env.ADMIN_PASSWORD;
if (!username || !password || password.length < 14 ||
    password === "use-a-unique-long-password" || username === "change-this-admin-name") {
  console.error("Set a unique ADMIN_USERNAME and ADMIN_PASSWORD (at least 14 characters) in .env first.");
  process.exit(1);
}
const db = new Database("./office-data.sqlite");
db.exec(`CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
const hash = bcrypt.hashSync(password, 12);
db.prepare(`INSERT INTO admins (username, password_hash) VALUES (?, ?)
ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash`).run(username, hash);
console.log("Admin account created/updated. Keep the .env file private.");
