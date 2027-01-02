gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
gh release download -R sparrowwallet/sparrow -p 'sparrowwallet-*x86_64.rpm' -O /tmp/sparrow.rpm --clobber; ls -la /tmp/sparrow.rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2 70G; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/today.sh root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/today.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
r 'growpart /dev/vda $(lsblk -no PARTN $(findmnt -no SOURCE / | sed "s/\[.*//")) ; btrfs filesystem resize max /; df -h / | tail -1'
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm root@127.0.0.1:/root/; r 'mkdir /root/tw; mv /root/*.rpm /root/tw/'
scp $O -i $V/key -P 2222 /tmp/sparrow.rpm root@127.0.0.1:/root/; p get; r 'rm -f /root/*.rpm; mv /root/tw/*.rpm /root/'; g install | tail -8; r reboot; sleep 15; up; desk; sleep 20
p make; p first; sleep 36; shot 1-first; p second; shot 2-second; p attack; p tell; sudo pkill qemu
