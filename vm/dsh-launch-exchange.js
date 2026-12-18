'use strict';
// Runs inside the dsh-vm VM (dsh-launch-exchange.service, 10.77.0.10:3081).
// `dsh web` only talks to browsers that hold its own signed cookie, and hands
// that cookie out in exchange for a launch token it prints at every start.
// nginx on the host sends users who already passed the login here; this helper
// does the exchange against dsh and relays the cookie, so the launch token
// never leaves the VM.

const http = require('node:http');
const { execFileSync } = require('node:child_process');

const BIND = '10.77.0.10';
const PORT = 3081;
const DSH_PORT = 3080;
const DSH_UNIT = 'dsh-web.service';

// The launch token of the running dsh: the newest one it printed to its journal.
// Null while dsh has not printed one yet.
function launchToken() {
  let line;
  try {
    line = execFileSync(
      'journalctl',
      ['-u', DSH_UNIT, '-o', 'cat', '--no-pager', '-r', '-n', '1', '-g', 'token='],
      { encoding: 'utf8' }
    );
  } catch {
    return null; // journalctl exits non-zero when nothing matches
  }
  const match = /[?&]token=([A-Za-z0-9_-]{16,})/.exec(line);
  return match ? match[1] : null;
}

function exchange(token, host) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      // dsh binds its cookie to the authority the browser uses, so pass that Host on.
      { host: BIND, port: DSH_PORT, path: `/?token=${token}`, method: 'GET', headers: { Host: host }, timeout: 10000 },
      (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode, cookies: res.headers['set-cookie'] || [] }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('dsh did not answer in time')));
    req.on('error', reject);
    req.end();
  });
}

function fail(res, status, message) {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`${message}\n`);
}

http
  .createServer(async (req, res) => {
    try {
      const token = launchToken();
      if (!token) return fail(res, 503, 'DeepSeek Harness is still starting; reload in a few seconds.');
      const { status, cookies } = await exchange(token, req.headers.host || BIND);
      if (status < 300 || status >= 400 || cookies.length === 0) {
        return fail(res, 502, `DeepSeek Harness refused the session exchange (status ${status}).`);
      }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        // The browser talks HTTPS to nginx, dsh itself only sees plain HTTP.
        'Set-Cookie': cookies.map((c) => (/;\s*secure/i.test(c) ? c : `${c}; Secure`)),
      });
      // A page that navigates, not a redirect: the cookie is SameSite=Strict and
      // would not be sent at the end of a redirect chain started from another site.
      res.end('<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/"><title>Opening…</title>');
    } catch (err) {
      console.error(err);
      fail(res, 502, 'DeepSeek Harness is not reachable.');
    }
  })
  .listen(PORT, BIND, () => console.log(`dsh-launch-exchange listening on ${BIND}:${PORT}`));
