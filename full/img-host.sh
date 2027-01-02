gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
gh release download -R rustdesk/rustdesk -p '*x86_64.AppImage' -O /tmp/RustDesk.AppImage; ls -la /tmp/RustDesk.AppImage
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/today.sh full/img.sh root@127.0.0.1:/root/; scp $O -i $V/key -P 2222 /tmp/RustDesk.AppImage alice@127.0.0.1:
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/img.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm root@127.0.0.1:/root/; p get; g install | tail -8; r reboot; sleep 15; up; desk; sleep 45
p electrum; shot 1-electrum; p cursor; shot 2-cursor; p rustdesk; shot 3-rustdesk; p approve; p steam; shot 4-steam; p discord; p node; p end; sudo pkill qemu
