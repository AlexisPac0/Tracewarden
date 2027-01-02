gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2 60G; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/decoy.sh /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/decoy.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
r 'growpart /dev/vda $(lsblk -no PARTN $(findmnt -no SOURCE / | sed "s/\[.*//")) ; btrfs filesystem resize max /; df -h / | tail -1; dnf -y -q install glibc-langpack-fr >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8'
g install | tail -8; a 'systemctl --user enable tracewarden-notify'; r reboot; sleep 15; up; desk; sleep 20
p get; p put; p files; shot 1-files; p others; shot 1b-others; r 'pkill -f /usr/share/code; pkill nextcloud'; p tell; p attack & sleep 25; shot 2-notif; wait; p approve; p tell; a 'systemd-run --user --collect -q --unit=app tracewarden-app'; sleep 14; shot 3-app; p end; sudo pkill qemu
