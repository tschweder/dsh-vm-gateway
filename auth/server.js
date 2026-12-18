'use strict';
// dsh-auth: login gateway in front of the DSH web UI.
// nginx asks GET /_auth/check (auth_request) for every request to the VM;
// this service owns the login form, the session cookie and the forced
// password change after a password was set by an administrator.
// No dependencies; runs on the system Node.

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const STATE_DIR = process.env.STATE_DIRECTORY || path.join(__dirname, 'state');
const USERS_FILE = path.join(STATE_DIR, 'users.json');
const SESSIONS_FILE = path.join(STATE_DIR, 'sessions.json');
const PORT = Number(process.env.PORT || 3440);
const ORIGIN = process.env.PUBLIC_ORIGIN || 'https://dsh.example.com';

const SITE = new URL(ORIGIN).host;

const COOKIE = '__Host-dsh_session';
const GATE_COOKIE = '__Host-dsh_gate';
const MAX_GATE_TRIES = 3;
const SESSION_TTL_MS = 30 * 24 * 3600 * 1000;
const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 200;
const MAX_FAILURES = 8;
const FAILURE_WINDOW_MS = 15 * 60 * 1000;
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

// ---------- storage ----------

function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return fallback;
    throw err;
  }
}

function writeJson(file, data) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function hashPassword(password, salt = crypto.randomBytes(16)) {
  const hash = crypto.scryptSync(password, salt, 64, SCRYPT);
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}

function verifyPassword(user, password) {
  const expected = Buffer.from(user.hash, 'hex');
  const actual = crypto.scryptSync(password, Buffer.from(user.salt, 'hex'), 64, SCRYPT);
  return crypto.timingSafeEqual(expected, actual);
}

// ---------- CLI: node server.js set-password <user> (password on stdin) ----------

if (process.argv[2] === 'set-password') {
  const name = process.argv[3];
  const password = fs.readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  if (!name || !password) {
    console.error('usage: echo <password> | node server.js set-password <user>');
    process.exit(2);
  }
  const users = readJson(USERS_FILE, {});
  users[name] = { ...hashPassword(password), mustChange: true };
  writeJson(USERS_FILE, users);
  // A reset password ends every existing login of that user.
  const sessions = readJson(SESSIONS_FILE, {});
  for (const [id, s] of Object.entries(sessions)) if (s.user === name) delete sessions[id];
  writeJson(SESSIONS_FILE, sessions);
  console.log(`password set for "${name}"; must be changed at next login`);
  process.exit(0);
}

// ---------- sessions ----------

let sessions = readJson(SESSIONS_FILE, {});

const sessionId = (token) => crypto.createHash('sha256').update(token).digest('hex');

function createSession(user) {
  const token = crypto.randomBytes(32).toString('base64url');
  sessions[sessionId(token)] = { user, exp: Date.now() + SESSION_TTL_MS };
  writeJson(SESSIONS_FILE, sessions);
  return token;
}

function dropSessionsOf(user) {
  for (const [id, s] of Object.entries(sessions)) if (s.user === user) delete sessions[id];
  writeJson(SESSIONS_FILE, sessions);
}

function pruneSessions() {
  const now = Date.now();
  let changed = false;
  for (const [id, s] of Object.entries(sessions)) {
    if (s.exp <= now) {
      delete sessions[id];
      changed = true;
    }
  }
  if (changed) writeJson(SESSIONS_FILE, sessions);
}
setInterval(pruneSessions, 3600 * 1000).unref();

function readCookie(req, name = COOKIE) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

// Returns { id, user, name } for a valid session, else null.
function currentSession(req) {
  const token = readCookie(req);
  if (!token) return null;
  const id = sessionId(token);
  const s = sessions[id];
  if (!s || s.exp <= Date.now()) return null;
  const user = readJson(USERS_FILE, {})[s.user];
  if (!user) return null;
  return { id, user, name: s.user };
}

const sessionCookie = (token) =>
  `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL_MS / 1000}`;
const clearedCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
const gateCookie = (tries) =>
  `${GATE_COOKIE}=${tries}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${tries ? 30 : 0}`;

// ---------- login throttling (per client address) ----------

const failures = new Map();

function throttled(ip) {
  const f = failures.get(ip);
  if (!f) return false;
  if (f.resetAt <= Date.now()) {
    failures.delete(ip);
    return false;
  }
  return f.count >= MAX_FAILURES;
}

function recordFailure(ip) {
  const f = failures.get(ip);
  if (!f || f.resetAt <= Date.now()) failures.set(ip, { count: 1, resetAt: Date.now() + FAILURE_WINDOW_MS });
  else f.count += 1;
}

// ---------- HTTP helpers ----------

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function page(title, body) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${esc(title)} · ${esc(SITE)}</title>
<style>
  :root { --bg:#f4f5f7; --card:#fff; --fg:#16181d; --muted:#5d6470; --line:#d5d9e0; --accent:#c8102e; --err:#b3261e; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#111317; --card:#1a1d23; --fg:#eceef2; --muted:#9aa2af; --line:#333842; --accent:#ef4860; --err:#ff8a80; }
  }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; padding:16px;
         background:var(--bg); color:var(--fg); font:16px/1.5 system-ui, sans-serif; }
  main { width:100%; max-width:380px; background:var(--card); border:1px solid var(--line);
         border-radius:12px; padding:28px; }
  h1 { margin:0 0 4px; font-size:1.35rem; }
  p { margin:0 0 18px; color:var(--muted); font-size:.95rem; }
  label { display:block; margin:14px 0 4px; font-size:.9rem; font-weight:600; }
  input { width:100%; padding:10px 12px; font:inherit; color:inherit; background:transparent;
          border:1px solid var(--line); border-radius:8px; }
  input:focus { outline:2px solid var(--accent); outline-offset:1px; }
  button { width:100%; margin-top:22px; padding:11px; font:inherit; font-weight:600; color:#fff;
           background:var(--accent); border:0; border-radius:8px; cursor:pointer; }
  .err { margin:0 0 6px; padding:10px 12px; border:1px solid var(--err); border-radius:8px;
         color:var(--err); font-size:.92rem; }
  .links { margin:18px 0 0; font-size:.88rem; text-align:center; }
  a { color:var(--accent); }
</style>
</head>
<body><main>${body}</main></body>
</html>`;
}

function sendHtml(res, status, html, headers = {}) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...headers,
  });
  res.end(html);
}

function redirect(res, location, headers = {}) {
  res.writeHead(303, { Location: location, 'Cache-Control': 'no-store', ...headers });
  res.end();
}

function readForm(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 4096) {
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(new URLSearchParams(Buffer.concat(chunks).toString('utf8'))));
    req.on('error', reject);
  });
}

// Forms are only accepted from our own pages. Browsers state that in
// Sec-Fetch-Site; Origin is only the fallback, because the pages are served
// with "Referrer-Policy: no-referrer", which turns it into "null" on form posts.
function sameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site) return site === 'same-origin';
  const origin = req.headers.origin;
  return !origin || origin === ORIGIN;
}

// ---------- pages ----------

function loginPage(error) {
  return page(
    'Sign in',
    `<h1>Sign in</h1>
<p>DeepSeek Harness on ${esc(SITE)}</p>
${error ? `<div class="err" role="alert">${esc(error)}</div>` : ''}
<form method="post" action="/_auth/login">
  <label for="u">User name</label>
  <input id="u" name="username" autocomplete="username" autocapitalize="none" required autofocus>
  <label for="p">Password</label>
  <input id="p" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>`
  );
}

function changePage(session, error) {
  const forced = session.user.mustChange;
  return page(
    'Change password',
    `<h1>Change password</h1>
<p>${
      forced
        ? 'Your password was set by an administrator. Choose your own password to continue.'
        : `Signed in as ${esc(session.name)}.`
    }</p>
${error ? `<div class="err" role="alert">${esc(error)}</div>` : ''}
<form method="post" action="/_auth/change">
  <input type="text" name="username" value="${esc(session.name)}" autocomplete="username" hidden>
  <label for="c">Current password</label>
  <input id="c" name="current" type="password" autocomplete="current-password" required autofocus>
  <label for="n">New password (at least ${MIN_PASSWORD_LENGTH} characters)</label>
  <input id="n" name="next" type="password" autocomplete="new-password" minlength="${MIN_PASSWORD_LENGTH}" required>
  <label for="r">Repeat new password</label>
  <input id="r" name="repeat" type="password" autocomplete="new-password" minlength="${MIN_PASSWORD_LENGTH}" required>
  <button type="submit">Save password</button>
</form>
${forced ? '' : '<p class="links"><a href="/">Back to the harness</a></p>'}`
  );
}

function logoutPage(session) {
  return page(
    'Sign out',
    `<h1>Sign out</h1>
<p>Signed in as ${esc(session.name)}.</p>
<form method="post" action="/_auth/logout"><button type="submit">Sign out</button></form>
<p class="links"><a href="/_auth/change">Change password</a> · <a href="/">Back to the harness</a></p>`
  );
}

function unavailablePage() {
  return page(
    'Harness not reachable',
    `<h1>Harness not reachable</h1>
<p>You are signed in, but DeepSeek Harness in the virtual machine is not answering. It may still be starting.</p>
<form method="get" action="/"><button type="submit">Try again</button></form>`
  );
}

// ---------- routes ----------

async function handle(req, res) {
  const url = new URL(req.url, ORIGIN);
  const route = `${req.method} ${url.pathname}`;
  const session = currentSession(req);
  const ip = req.headers['x-real-ip'] || req.socket.remoteAddress;

  if (route === 'GET /_auth/check') {
    // 200 lets the request through to the VM; a pending password change does not.
    res.writeHead(session && !session.user.mustChange ? 200 : 401);
    return res.end();
  }

  // nginx sends every 401 here: from the session check above, or from the
  // harness itself when the browser has no harness cookie yet.
  if (route === 'GET /_auth/gate') {
    if (!session) return redirect(res, '/_auth/login');
    if (session.user.mustChange) return redirect(res, '/_auth/change');
    // Signed in, so the harness refused: fetch its cookie (/_auth/dsh-session
    // is answered inside the VM). Give up after a few rounds instead of looping.
    const tries = Number(readCookie(req, GATE_COOKIE)) || 0;
    if (tries >= MAX_GATE_TRIES) return sendHtml(res, 502, unavailablePage(), { 'Set-Cookie': gateCookie(0) });
    return redirect(res, '/_auth/dsh-session', { 'Set-Cookie': gateCookie(tries + 1) });
  }

  // nginx shows this when the VM or the harness in it is down.
  if (route === 'GET /_auth/unavailable') return sendHtml(res, 503, unavailablePage());

  if (route === 'GET /_auth/login') {
    if (session) return redirect(res, session.user.mustChange ? '/_auth/change' : '/');
    return sendHtml(res, 200, loginPage());
  }

  if (route === 'POST /_auth/login') {
    if (!sameOrigin(req)) return sendHtml(res, 403, loginPage('Request rejected.'));
    if (throttled(ip)) {
      return sendHtml(res, 429, loginPage('Too many failed attempts. Try again in 15 minutes.'));
    }
    const form = await readForm(req);
    const name = (form.get('username') || '').trim();
    const password = form.get('password') || '';
    const users = readJson(USERS_FILE, {});
    const user = Object.hasOwn(users, name) ? users[name] : null;
    // Hash even for unknown users so both cases take the same time.
    const ok = user ? verifyPassword(user, password) : (hashPassword(password), false);
    if (!ok) {
      recordFailure(ip);
      console.log(`login failed user=${JSON.stringify(name.slice(0, 40))} ip=${ip}`);
      return sendHtml(res, 401, loginPage('Wrong user name or password.'));
    }
    failures.delete(ip);
    console.log(`login ok user=${name} ip=${ip}`);
    return redirect(res, user.mustChange ? '/_auth/change' : '/', { 'Set-Cookie': sessionCookie(createSession(name)) });
  }

  if (route === 'GET /_auth/change') {
    if (!session) return redirect(res, '/_auth/login');
    return sendHtml(res, 200, changePage(session));
  }

  if (route === 'POST /_auth/change') {
    if (!session) return redirect(res, '/_auth/login');
    if (!sameOrigin(req)) return sendHtml(res, 403, changePage(session, 'Request rejected.'));
    if (throttled(ip)) {
      return sendHtml(res, 429, changePage(session, 'Too many failed attempts. Try again in 15 minutes.'));
    }
    const form = await readForm(req);
    const current = form.get('current') || '';
    const next = form.get('next') || '';
    let error = null;
    if (!verifyPassword(session.user, current)) {
      recordFailure(ip);
      error = 'The current password is wrong.';
    } else if (next !== (form.get('repeat') || '')) error = 'The two new passwords do not match.';
    else if (next.length < MIN_PASSWORD_LENGTH) error = `The new password needs at least ${MIN_PASSWORD_LENGTH} characters.`;
    else if (next.length > MAX_PASSWORD_LENGTH) error = `The new password may have at most ${MAX_PASSWORD_LENGTH} characters.`;
    else if (next === current) error = 'The new password must differ from the current one.';
    if (error) return sendHtml(res, 400, changePage(session, error));

    const users = readJson(USERS_FILE, {});
    users[session.name] = { ...hashPassword(next), mustChange: false };
    writeJson(USERS_FILE, users);
    // Every other login of this user ends with the old password.
    dropSessionsOf(session.name);
    console.log(`password changed user=${session.name} ip=${ip}`);
    return redirect(res, '/', { 'Set-Cookie': sessionCookie(createSession(session.name)) });
  }

  if (route === 'GET /_auth/logout') {
    if (!session) return redirect(res, '/_auth/login');
    return sendHtml(res, 200, logoutPage(session));
  }

  if (route === 'POST /_auth/logout') {
    if (session && sameOrigin(req)) {
      delete sessions[session.id];
      writeJson(SESSIONS_FILE, sessions);
    }
    return redirect(res, '/_auth/login', { 'Set-Cookie': clearedCookie });
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('not found\n');
}

http
  .createServer((req, res) => {
    handle(req, res).catch((err) => {
      console.error(err);
      if (!res.headersSent) res.writeHead(err.status || 500, { 'Content-Type': 'text/plain' });
      res.end('error\n');
    });
  })
  .listen(PORT, '127.0.0.1', () => console.log(`dsh-auth listening on 127.0.0.1:${PORT}`));
