#!/bin/sh
# Benchmark spicealert and its engines in a throwaway Ubuntu VM: `uv run just bench [stage...]`.
# Needs qemu-system-x86_64, KVM access, xorriso, about 3 GB of free memory and 10 GB in /var/tmp.
# Nothing is installed on this machine; the VM is deleted afterwards. The Ubuntu image
# stays in ~/.cache/spicealert-bench.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
deb="$here/../dist/spicealert_$(uv version --short)_all.deb"
port=${BENCH_SSH_PORT:-22922}
url=https://cloud-images.ubuntu.com/releases/26.04/release
img=ubuntu-26.04-server-cloudimg-amd64.img
cache=${XDG_CACHE_HOME:-$HOME/.cache}/spicealert-bench

mkdir -p "$cache"
curl -fsSL "$url/SHA256SUMS" -o "$cache/SHA256SUMS"
verify() { (cd "$cache" && grep " \*\?$img\$" SHA256SUMS | sha256sum -c --status -); }
if ! verify; then
  echo "downloading $img" >&2
  curl -fsSL "$url/$img" -o "$cache/$img"
  verify || { echo "$img: checksum mismatch" >&2 && exit 1; }
fi

# not /tmp: it is often RAM-backed, and the disk grows to several GB
work=$(mktemp -d /var/tmp/spicealert-bench.XXXXXX)
cleanup() {
  if [ -f "$work/pid" ]; then kill "$(cat "$work/pid")" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir "$work/seed"
ssh-keygen -q -t ed25519 -N '' -C bench -f "$work/key"
echo 'instance-id: spicealert-bench' >"$work/seed/meta-data"
printf '#cloud-config\nssh_authorized_keys: ["%s"]\n' "$(cat "$work/key.pub")" >"$work/seed/user-data"
xorriso -as mkisofs -quiet -V cidata -J -r -o "$work/seed.iso" "$work/seed" 2>/dev/null
qemu-img create -q -f qcow2 -F qcow2 -b "$cache/$img" "$work/disk.qcow2" 20G
qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 3072 -display none -daemonize \
  -pidfile "$work/pid" \
  -drive "file=$work/disk.qcow2,if=virtio,cache=unsafe" \
  -drive "file=$work/seed.iso,if=virtio,format=raw,readonly=on" \
  -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22"

vm() {
  ssh -i "$work/key" -p "$port" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 \
    -o ServerAliveInterval=15 ubuntu@127.0.0.1 "$@"
}
tries=0
until vm true 2>/dev/null; do
  tries=$((tries + 1))
  [ "$tries" -lt 60 ] || { echo "the VM did not come up" >&2 && exit 1; }
  sleep 2
done
vm 'cloud-init status --wait >/dev/null; cat >spicealert.deb' <"$deb"
vm 'cat >guest.py' <"$here/guest.py"
vm sudo python3 -u guest.py "$@"
