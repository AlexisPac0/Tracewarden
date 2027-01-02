gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2 60G; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/mine.sh full/spin.py /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/mine.sh $*"; }
g install | tail -5; p far; p honest; p attack; p normal; p tell
sudo pkill qemu
