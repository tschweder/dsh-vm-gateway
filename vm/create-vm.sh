#!/usr/bin/env bash
# Runs on the host as root. Creates the libvirt network and the
# dsh-vm VM from an Ubuntu cloud image. Expects the files of this folder
# in the current directory and the firewall (dsh-vm-firewall.service) active.
set -euo pipefail

NAME=dsh-vm
IMAGES=/var/lib/libvirt/images
BASE_URL=https://cloud-images.ubuntu.com/resolute/current
BASE_IMG=resolute-server-cloudimg-amd64.img
KEY=$HOME/.ssh/dsh-vm_ed25519

nft list table inet dsh_vm >/dev/null || { echo "firewall table inet dsh_vm is not loaded" >&2; exit 1; }
if virsh dominfo "$NAME" >/dev/null 2>&1; then echo "VM $NAME already exists" >&2; exit 1; fi

# Key this host uses to administer the VM
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C "host->$NAME" -f "$KEY"

if ! virsh net-info dsh-net >/dev/null 2>&1; then
  virsh net-define dsh-net.xml
  virsh net-autostart dsh-net
  virsh net-start dsh-net
fi

cd "$IMAGES"
if [ ! -f "$BASE_IMG" ]; then
  curl -fsSLO "$BASE_URL/$BASE_IMG"
  curl -fsSL "$BASE_URL/SHA256SUMS" | grep " \*$BASE_IMG\$" | sha256sum -c -
fi
qemu-img convert -f qcow2 -O qcow2 "$BASE_IMG" "$NAME.qcow2"
qemu-img resize "$NAME.qcow2" 40G
cd - >/dev/null

sed "s|__SSH_PUBKEY__|$(cat "$KEY.pub")|" user-data.yaml > /tmp/$NAME-user-data.yaml

virt-install \
  --name "$NAME" \
  --memory 8192 --vcpus 4 --cpu host-passthrough \
  --osinfo detect=on,require=off \
  --disk "path=$IMAGES/$NAME.qcow2,format=qcow2,bus=virtio,discard=unmap" \
  --network "network=dsh-net,model=virtio,mac=52:54:00:77:00:10" \
  --cloud-init "user-data=/tmp/$NAME-user-data.yaml,network-config=network-config.yaml" \
  --import --graphics none --console pty,target_type=serial \
  --noautoconsole --autostart

rm -f /tmp/$NAME-user-data.yaml

# virt-install treats this first boot as an installation: the VM powers off
# instead of rebooting when it ends. Wait for cloud-init, then stop and start
# it once so that later reboots behave normally.
echo "VM $NAME started; waiting for its first boot (cloud-init) ..."
vm() { ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=3 dsh@10.77.0.10 "$@"; }
for _ in $(seq 1 120); do vm true 2>/dev/null && break; sleep 5; done
vm 'cloud-init status --wait'
virsh shutdown "$NAME"
for _ in $(seq 1 60); do [ "$(virsh domstate "$NAME")" = "shut off" ] && break; sleep 2; done
virt-xml "$NAME" --edit --events on_crash=restart
virsh start "$NAME"
echo "VM $NAME is ready. Next: copy provision-dsh.sh and dsh-launch-exchange.js to /tmp in the VM and run provision-dsh.sh there."
