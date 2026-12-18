#!/usr/bin/env bash
# Runs inside the dsh-vm VM as user dsh (after cloud-init finished).
# Installs Node and DeepSeek Harness and starts its web UI as a service.
set -euo pipefail

NODE_MAJOR=24          # dsh needs Node >= 24.9
DSH_VERSION=0.2.2-rc.5

# Node from the official tarball, checksum verified
if ! command -v node >/dev/null || [ "$(node -p 'process.versions.node.split(".")[0]')" != "$NODE_MAJOR" ]; then
  cd /tmp
  dist=https://nodejs.org/dist/latest-v$NODE_MAJOR.x
  tarball=$(curl -fsSL "$dist/SHASUMS256.txt" | grep -o "node-v[0-9.]*-linux-x64.tar.xz" | head -1)
  curl -fsSLO "$dist/$tarball"
  curl -fsSL "$dist/SHASUMS256.txt" | grep " $tarball\$" | sha256sum -c -
  sudo tar -xJf "$tarball" -C /usr/local --strip-components=1 --no-same-owner
  rm -f "$tarball"
fi
node --version

# dsh's native helpers (terminal, subprocess spawning) are built by install scripts
sudo npm install -g --no-fund --no-audit \
  --allow-scripts=@deepseek-ai/dsh-subprocess-local,koffi,node-pty,protobufjs \
  "@deepseek-ai/dsh@$DSH_VERSION"
dsh --version

# dsh's plugin manager runs pnpm from PATH to install plugin bundles
sudo npm install -g --no-fund --no-audit pnpm@12.29.0

# The transcribe_audio tool of the voice plugin converts audio files with ffmpeg
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ffmpeg

mkdir -p "$HOME/workspace"

sudo tee /etc/systemd/system/dsh-web.service >/dev/null <<'UNIT'
[Unit]
Description=DeepSeek Harness web UI
After=network-online.target
Wants=network-online.target

[Service]
User=dsh
Group=dsh
WorkingDirectory=/home/dsh/workspace
Environment=HOME=/home/dsh
Environment=PATH=/usr/local/bin:/usr/bin:/bin
# Reached only through nginx on the host, which handles TLS and the login.
ExecStart=/usr/local/bin/dsh web --host 10.77.0.10 --port 3080 --no-open --public-url https://dsh.example.com/ --trusted-host dsh.example.com
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

# Helper that trades dsh's launch token for its browser cookie (see the script)
sudo install -D -m 0644 /tmp/dsh-launch-exchange.js /opt/dsh-launch/exchange.js
sudo tee /etc/systemd/system/dsh-launch-exchange.service >/dev/null <<'UNIT'
[Unit]
Description=Session exchange between the host's login and DeepSeek Harness
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
# Reads the launch token from the journal of dsh-web.service
SupplementaryGroups=systemd-journal
ExecStart=/usr/local/bin/node /opt/dsh-launch/exchange.js
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT

sudo systemctl daemon-reload
sudo systemctl enable dsh-web.service dsh-launch-exchange.service
sudo systemctl restart dsh-web.service dsh-launch-exchange.service
sleep 6
systemctl --no-pager --lines=0 status dsh-web.service dsh-launch-exchange.service
