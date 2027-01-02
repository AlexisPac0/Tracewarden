gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2 60G; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/mine.sh full/paste.sh full/spin.py /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/paste.sh $*"; }; m(){ r "bash /root/mine.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
r 'growpart /dev/vda $(lsblk -no PARTN $(findmnt -no SOURCE / | sed "s/\[.*//")) ; btrfs filesystem resize max / | tail -1'
g install | tail -5; desk; p far; p honest; m far; (echo "######## mining, at the same time"; m attack; m normal) > /tmp/mine.txt 2>&1 & p attack; p tell; wait; cat /tmp/mine.txt
sudo pkill qemu
