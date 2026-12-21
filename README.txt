RAAYITUU HEALTH OFFICE WEBSITE - SECURE ADMIN STARTER

IMPORTANT
- This is a starter project, not a fully deployed government website.
- The public page is open. /admin is protected by server-side login.
- Login protection is implemented on the server; do not put passwords in HTML.
- Before public deployment, configure HTTPS, back up the SQLite database, keep .env secret,
  and have the office's authorized IT person review security and privacy requirements.
- Admin login is not yet a full content-management system; this starter establishes secure
  login/session endpoints. News editing and staff roles can be added next.

RUN ON A COMPUTER/SERVER
1. Install a current supported Node.js LTS version.
2. Extract this folder.
3. Copy .env.example to .env.
4. Set SESSION_SECRET to a long random secret (at least 32 characters).
5. Set a unique ADMIN_USERNAME and ADMIN_PASSWORD (at least 14 characters).
6. Run: npm install
7. Run: npm run create-admin
8. Run: npm start
9. Open http://localhost:3000 for the public website.
10. Open http://localhost:3000/admin for admin login.

DEPLOYMENT
Use a hosting provider that supports Node.js, persistent disk storage and HTTPS.
Set environment variables in the hosting dashboard rather than uploading .env.
Do not use ephemeral storage for the SQLite database or session database.
Set NODE_ENV=production so secure cookies require HTTPS.
Have an authorized administrator maintain credentials and backups.
