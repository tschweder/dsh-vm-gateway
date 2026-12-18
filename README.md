# dsh-vm-gateway

Put a self-hosted AI coding agent on the public internet without giving it the server.

The agent here is DeepSeek Harness (`dsh web`), a browser UI for an agent
that runs shell commands, installs packages and edits files. Its web UI has no user login, and the agent needs root-like
freedom to be useful. So this repo does two things:

1. **It never runs on the host.** The agent lives in a KVM virtual machine with passwordless sudo *inside* the VM and a
   firewall that only lets it reach the public internet. Not the host, not Docker, not any private range.
2. **Nobody reaches it without a login.** nginx checks every request against a small auth service (`auth_request`).
   Accounts are created by an administrator, and the first login forces a password change.

It runs in production at `austria.stragas.com` (private, login required), next to several other sites on the same host.

| Sign-in | Forced password change |
|---|---|
| ![Login page](docs/screenshots/login.png) | ![Password change after an admin reset](docs/screenshots/forced-change.png) |

## Architecture

```
browser ──HTTPS──> nginx (host) ──auth_request──> dsh-auth (host, 127.0.0.1:3440)
                     │                             login, sessions, forced password change
                     │
                     └── signed-in users only ──> KVM guest "dsh-vm" 10.77.0.10
                                                   ├─ :3080  dsh web (the agent UI)
                                                   └─ :3081  dsh-launch-exchange
                                                             (trades dsh's launch token for its cookie)

nft table inet dsh_vm (host):
  guest -> internet (IPv4)            allowed
  guest -> host / Docker / RFC1918 / IPv6   dropped
  host  -> guest                      allowed (nginx, ssh)
  Docker containers -> guest          dropped
```

## What is in here

| Path | What it does |
|---|---|
| `auth/server.js` | Login gateway, ~400 lines, **zero dependencies** (Node standard library only). scrypt password hashes, random session tokens stored only as SHA-256, `__Host-` cookies, constant-time comparison, same timing for unknown users, per-IP throttling (8 failures / 15 min), CSRF protection via `Sec-Fetch-Site`, strict CSP on every page. CLI `set-password` for admins. |
| `deploy/dsh-gateway.nginx` | The vhost: `auth_request` on every location, `/_auth/check` is `internal`, a gate that tells "no login" apart from "logged in, but the agent wants its own cookie", WebSocket + long-running streams, upload size set at server level (otherwise the auth subrequest fails with 413). |
| `deploy/dsh-auth.service` | systemd unit with sandboxing: `ProtectSystem=strict`, `ProtectHome`, `PrivateDevices`, empty capability set, own state directory with mode 0700. |
| `deploy/dsh-vm-firewall.nft` + `.service` | The network fence. A separate nft table with drop rules only, so libvirt's and Docker's own rules stay untouched. Loaded before libvirt starts. |
| `vm/create-vm.sh` | Creates the libvirt network and the VM from a checksum-verified Ubuntu cloud image (4 vCPU, 8 GB, 40 GB), with a fresh host-only SSH key. Refuses to run if the firewall is not loaded. |
| `vm/user-data.yaml`, `vm/network-config.yaml`, `vm/dsh-net.xml` | cloud-init and network: static address, public resolvers, no DHCP/DNS from the host, password login disabled. |
| `vm/provision-dsh.sh` | Inside the VM: Node from the official tarball (checksum verified), dsh, systemd units for the UI and the exchange helper. |
| `vm/dsh-launch-exchange.js` | dsh only accepts browsers holding a cookie it issues for a one-time launch token printed at every start. This helper reads the token from the journal *inside the VM*, does the exchange and relays only the cookie, so the token never leaves the VM. |
| `test/auth.test.js` | Black-box tests: starts the real service with a throwaway state directory and walks the whole flow. |

## Login flow

1. nginx asks `/_auth/check` for every request. No valid session → `/_auth/gate` → `/_auth/login`.
2. A password set by an administrator must be changed at the next login before anything is let through.
   Changing it ends every other session of that user.
3. Signed in, but `dsh` answers 401 → the gate sends the browser to `/_auth/dsh-session` (answered inside the VM),
   which hands out dsh's cookie. After three failed rounds the gate shows "not reachable" instead of looping.

## Tests

```bash
npm test          # node --test, no dependencies to install
```

```
✔ passwords are stored as scrypt hashes, never in clear text
✔ without a session, nginx gets 401 and the gate sends the browser to the login
✔ wrong password is rejected, unknown user looks the same
✔ cross-site form posts are refused
✔ admin-set password must be changed before anything is let through
✔ a forged cookie is not a session
✔ repeated failures from one address are throttled
ℹ tests 7  pass 7  fail 0
```

The firewall file parses with `nft -c -f deploy/dsh-vm-firewall.nft`.

## Run the gateway locally

```bash
echo 'initial-password-1' | STATE_DIRECTORY=./state node auth/server.js set-password alice
STATE_DIRECTORY=./state PORT=3440 PUBLIC_ORIGIN=http://127.0.0.1:3440 node auth/server.js
# open http://127.0.0.1:3440/_auth/login
```

The cookies are `Secure` and `__Host-` prefixed, so a full browser login needs HTTPS (as in production behind nginx).

## Setting it up on a server

Replace `dsh.example.com` with your domain and `eth0` in the nft file with your uplink interface.

1. Host packages: `qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients virtinst cloud-image-utils ovmf dnsmasq-base`.
2. Install `deploy/dsh-vm-firewall.nft` to `/etc/dsh-gateway/` and enable `dsh-vm-firewall.service`.
3. Run `vm/create-vm.sh` on the host, then `vm/provision-dsh.sh` inside the VM.
4. Install `auth/server.js` to `/opt/dsh-auth/`, create the system user `dsh-auth`, enable `dsh-auth.service`, set a password:
   ```bash
   echo 'initial-password' | runuser -u dsh-auth -- env STATE_DIRECTORY=/var/lib/dsh-auth \
     node /opt/dsh-auth/server.js set-password alice
   ```
5. nginx: get a certificate (`certbot --nginx -d dsh.example.com`), then install `deploy/dsh-gateway.nginx`.

## Tech

Node.js (standard library only), nginx `auth_request`, systemd hardening, nftables, KVM/libvirt, cloud-init.

## Status

In daily use since December 2026 on a single shared host. One known trade-off: sessions are kept in a JSON file
and login throttling is in memory, which is fine for a handful of users and one process, not for a cluster.

## License

MIT
