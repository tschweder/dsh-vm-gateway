'use strict';
// Black-box test of auth/server.js: starts the real service on a free port with
// a throwaway state directory and walks through the login flow nginx relies on.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');

const SERVER = path.join(__dirname, '..', 'auth', 'server.js');
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auth-'));
let port;
let child;

const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

const env = () => ({ ...process.env, STATE_DIRECTORY: stateDir, PORT: String(port) });

function setPassword(user, password) {
  execFileSync(process.execPath, [SERVER, 'set-password', user], { env: env(), input: `${password}\n` });
}

async function req(method, pathname, { cookie, form, headers = {} } = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, {
    method,
    redirect: 'manual',
    headers: {
      ...(cookie ? { Cookie: cookie } : {}),
      ...(form ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}),
      ...headers,
    },
    body: form ? new URLSearchParams(form).toString() : undefined,
  });
  const setCookie = res.headers.getSetCookie().find((c) => c.startsWith('__Host-dsh_session='));
  const session = setCookie ? setCookie.split(';')[0] : null;
  return { status: res.status, location: res.headers.get('location'), session, body: await res.text() };
}

before(async () => {
  port = await freePort();
  setPassword('alice', 'initial-password-1');
  child = spawn(process.execPath, [SERVER], { env: env(), stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((resolve) => child.stdout.once('data', resolve)); // "listening on ..."
});

after(() => {
  child.kill();
  fs.rmSync(stateDir, { recursive: true, force: true });
});

test('passwords are stored as scrypt hashes, never in clear text', () => {
  const users = JSON.parse(fs.readFileSync(path.join(stateDir, 'users.json'), 'utf8'));
  assert.equal(users.alice.mustChange, true);
  assert.match(users.alice.hash, /^[0-9a-f]{128}$/);
  assert.ok(!JSON.stringify(users).includes('initial-password-1'));
});

test('without a session, nginx gets 401 and the gate sends the browser to the login', async () => {
  assert.equal((await req('GET', '/_auth/check')).status, 401);
  const gate = await req('GET', '/_auth/gate');
  assert.equal(gate.status, 303);
  assert.equal(gate.location, '/_auth/login');
});

test('wrong password is rejected, unknown user looks the same', async () => {
  const wrong = await req('POST', '/_auth/login', { form: { username: 'alice', password: 'nope' } });
  const unknown = await req('POST', '/_auth/login', { form: { username: 'mallory', password: 'nope' } });
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  assert.equal(wrong.body, unknown.body);
});

test('cross-site form posts are refused', async () => {
  const res = await req('POST', '/_auth/login', {
    form: { username: 'alice', password: 'initial-password-1' },
    headers: { 'Sec-Fetch-Site': 'cross-site' },
  });
  assert.equal(res.status, 403);
  assert.equal(res.session, null);
});

test('admin-set password must be changed before anything is let through', async () => {
  const login = await req('POST', '/_auth/login', { form: { username: 'alice', password: 'initial-password-1' } });
  assert.equal(login.status, 303);
  assert.equal(login.location, '/_auth/change');
  assert.ok(login.session);
  const first = login.session;

  // Signed in, but the pending change still blocks the harness.
  assert.equal((await req('GET', '/_auth/check', { cookie: first })).status, 401);
  assert.equal((await req('GET', '/_auth/gate', { cookie: first })).location, '/_auth/change');

  const change = (next, repeat = next, current = 'initial-password-1') =>
    req('POST', '/_auth/change', { cookie: first, form: { current, next, repeat } });
  assert.equal((await change('too-short')).status, 400);
  assert.equal((await change('long-enough-password', 'something-else-entirely')).status, 400);
  assert.equal((await change('initial-password-1')).status, 400); // must differ
  assert.equal((await change('long-enough-password', undefined, 'wrong-current')).status, 400);

  const ok = await change('my-own-password-42');
  assert.equal(ok.status, 303);
  assert.equal(ok.location, '/');
  assert.ok(ok.session);

  // The change ends the old session and the new one passes the check.
  assert.equal((await req('GET', '/_auth/check', { cookie: first })).status, 401);
  assert.equal((await req('GET', '/_auth/check', { cookie: ok.session })).status, 200);

  // Signed in and the harness answered 401: the gate fetches the harness cookie.
  const gate = await req('GET', '/_auth/gate', { cookie: ok.session });
  assert.equal(gate.location, '/_auth/dsh-session');

  // Logout ends the session.
  await req('POST', '/_auth/logout', { cookie: ok.session });
  assert.equal((await req('GET', '/_auth/check', { cookie: ok.session })).status, 401);
});

test('a forged cookie is not a session', async () => {
  assert.equal((await req('GET', '/_auth/check', { cookie: '__Host-dsh_session=forged' })).status, 401);
});

test('repeated failures from one address are throttled', async () => {
  const headers = { 'X-Real-IP': '203.0.113.7' };
  let last;
  for (let i = 0; i < 9; i++) {
    last = await req('POST', '/_auth/login', { form: { username: 'alice', password: 'bad' }, headers });
  }
  assert.equal(last.status, 429);
  // Even the right password is refused while throttled.
  const right = await req('POST', '/_auth/login', { form: { username: 'alice', password: 'my-own-password-42' }, headers });
  assert.equal(right.status, 429);
});
