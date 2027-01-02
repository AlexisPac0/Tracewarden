# host.sh base|try : a real Fedora Workstation in a virtual machine, attacked from this one
exec 2>&1
V=/mnt/vm; W=$PWD; mkdir -p /tmp/shots; export DEBIAN_FRONTEND=noninteractive
command -v qemu-system-x86_64 >/dev/null || (sudo apt-get update -q && sudo apt-get install -y -q qemu-system-x86 qemu-utils genisoimage sshpass imagemagick jq socat ncat nmap build-essential linux-headers-$(uname -r)) >/tmp/apt.log 2>&1 || tail -5 /tmp/apt.log
sudo chmod 666 /dev/kvm
[ -f $V/key ] || ssh-keygen -q -t ed25519 -N '' -f $V/key
O="-q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
r(){ ssh $O -i $V/key -p 2222 root@127.0.0.1 "$@"; }
a(){ ssh $O -i $V/key -p 2222 alice@127.0.0.1 "$@"; }
mon(){ echo "$*" | sudo socat - UNIX-CONNECT:/tmp/mon | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | tail -n +3; }
shot(){ mon screendump /tmp/x.ppm >/dev/null; sleep 1; sudo convert /tmp/x.ppm /tmp/shots/$1.png; sudo chmod 644 /tmp/shots/$1.png; echo "PIC $1 $(convert /tmp/shots/$1.png -quality 70 jpg:- | base64 -w0)"; }
up(){ for i in $(seq 120); do r true 2>/dev/null && return; sleep 3; done; echo "NO SSH"; sudo tail -30 /tmp/serial.log; shot nossh; exit 1; }
boot(){ sudo qemu-system-x86_64 -enable-kvm -machine q35 -cpu host -smp 4 -m 8G -drive file=$1,if=virtio,cache=unsafe,discard=unmap -drive file=$V/seed.iso,media=cdrom,readonly=on \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8080-:80 -device virtio-net-pci,netdev=n0 -audiodev none,id=a0 -device ich9-intel-hda -device hda-duplex,audiodev=a0 \
  -device qemu-xhci,id=x -device usb-tablet,bus=x.0 -vga none -device virtio-vga,xres=1440,yres=900 -display none -monitor unix:/tmp/mon,server,nowait -qmp unix:/tmp/qmp,server,nowait -serial file:/tmp/serial.log -daemonize || exit 1; up; }
off(){ r poweroff; for i in $(seq 60); do pgrep -f qemu-system >/dev/null || return; sleep 2; done; sudo pkill qemu; }
cat > /tmp/user-data <<U
#cloud-config
disable_root: false
ssh_pwauth: true
users:
  - name: root
    ssh_authorized_keys: ["$(cat $V/key.pub)"]
  - name: alice
    gecos: Alice
    groups: [wheel]
    lock_passwd: false
    plain_text_passwd: correct-horse
    ssh_authorized_keys: ["$(cat $V/key.pub)"]
U
echo "instance-id: i$RANDOM$RANDOM" > /tmp/meta-data; echo "local-hostname: pc" >> /tmp/meta-data
(cd /tmp && genisoimage -quiet -output $V/seed.iso -volid cidata -joliet -rock user-data meta-data)
if [ "$1" = base ]; then
  [ -f $V/base.qcow2 ] && { ls -lh $V/base.qcow2; exit; }
  B=https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/
  F=$(curl -sSL $B | grep -o 'Fedora-Cloud-Base-Generic-45[^"<>]*x86_64.qcow2' | head -1); echo "image $F"
  curl -sSL -o $V/cloud.qcow2 $B$F || exit 1; qemu-img create -q -f qcow2 -b $V/cloud.qcow2 -F qcow2 $V/work.qcow2 40G
  boot $V/work.qcow2; r 'cat /etc/fedora-release; uname -r; getenforce; df -h / | tail -1'
  time r 'dnf -y install @workstation-product-environment >/tmp/dnf.log 2>&1; tail -2 /tmp/dnf.log
    dnf -y install httpd nmap nmap-ncat socat gcc make kernel-devel-$(uname -r) elfutils-libelf-devel jq alsa-utils ImageMagick audit php-cli git nodejs npm python3-pip >>/tmp/dnf.log 2>&1; tail -2 /tmp/dnf.log
    systemctl set-default graphical.target; rpm -q gnome-shell firefox pipewire libnotify webkit2gtk4.1
    printf "[daemon]\nAutomaticLoginEnable=True\nAutomaticLogin=alice\n" > /etc/gdm/custom.conf
    mkdir -p /etc/dconf/db/local.d /etc/dconf/profile; printf "user-db:user\nsystem-db:local\n" > /etc/dconf/profile/user
    printf "[org/gnome/desktop/session]\nidle-delay=uint32 0\n[org/gnome/desktop/screensaver]\nlock-enabled=false\n[org/gnome/shell]\nwelcome-dialog-last-shown-version=\"9999\"\n[org/gnome/desktop/interface]\nenable-animations=false\n[org/gnome/software]\ndownload-updates=false\nallow-updates=false\n" > /etc/dconf/db/local.d/00; dconf update
    dnf -y remove gnome-initial-setup gnome-tour >/dev/null 2>&1; dnf clean all >/dev/null; fstrim -a; df -h / | tail -1'
  off; time qemu-img convert -c -o compression_type=zstd -O qcow2 $V/work.qcow2 $V/base.qcow2; ls -lh $V/base.qcow2; rm -f $V/work.qcow2 $V/cloud.qcow2; exit
fi
source $W/full/$(cat full/which)-host.sh
