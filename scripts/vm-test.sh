#!/usr/bin/env bash
# Runs the tests that load programs into the kernel, in a small virtual machine: `cargo xtask vm-test`.
#
# Usage: scripts/vm-test.sh [KERNEL]
#   KERNEL  the kernel to try (default: the one of this machine, /boot/vmlinuz-$(uname -r))
#
# Needs qemu-system-x86_64, a static busybox and cpio. The machine has no disk and no network, and ends with the tests.
set -euo pipefail
cd "$(dirname "$0")/.."

kernel=${1:-/boot/vmlinuz-$(uname -r)}
[ -r "$kernel" ] || { echo "vm-test: cannot read the kernel $kernel; give another one" >&2; exit 1; }
for tool in qemu-system-x86_64 busybox cpio jq; do
  command -v "$tool" >/dev/null || { echo "vm-test: $tool is missing" >&2; exit 1; }
done

tests=$(cargo test -p tw-sensor --test exec_kernel --no-run --message-format=json |
  jq -r 'select(.executable != null and .target.name == "exec_kernel") | .executable')

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root"/{bin,proc,sys,dev,tmp}
chmod 755 "$root"
cp "$(command -v busybox)" "$root/bin/busybox"
cp "$tests" "$root/tests"
# What the tests are linked with, and what they start.
{ ldd "$tests"; for tool in bash base64 echo unshare; do
  install -D -m 755 "$(type -P "$tool")" "$root/usr/bin/$tool"
  ldd "$root/usr/bin/$tool"
done; } | grep -oE '/[^ ]+' | sort -u | while read -r library; do
  install -D -m 755 "$library" "$root$library"
done
cat > "$root/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
/bin/busybox mount -t devtmpfs dev /dev
/bin/busybox mount -t tmpfs tmp /tmp
/bin/busybox ln -s /proc/self/fd /dev/fd
/bin/busybox ip link set lo up
# They stand for other machines.
for address in 192.0.2.1 192.0.2.2 10.99.0.1; do /bin/busybox ip addr add $address/32 dev lo; done
/bin/busybox ip -6 addr add 2001:db8::1/128 dev lo
/bin/busybox uname -r
/tests --ignored --test-threads=1 && echo "vm-test: passed"
/bin/busybox poweroff -f
INIT
chmod 755 "$root/init"
(cd "$root" && find . | cpio --quiet -o -H newc | gzip -1) > "$work/initrd"

# Without hardware help, it is slow and still right.
accel=tcg
[ -w /dev/kvm ] && accel=kvm
timeout 600 qemu-system-x86_64 -accel "$accel" -cpu max -smp 2 -m 1536 -nographic -no-reboot -nic none \
  -kernel "$kernel" -initrd "$work/initrd" -append "console=ttyS0 quiet panic=-1" | tee "$work/log"
grep -q "vm-test: passed" "$work/log"
