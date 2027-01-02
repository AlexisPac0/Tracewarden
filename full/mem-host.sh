gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/mem.sh /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; m(){ r "bash /root/mem.sh $*"; }
g install | tail -5; sleep 20; m installed; r reboot; sleep 15; up; m boot; sleep 45; m one-minute; sleep 90; m two-minutes
r 'mkdir -p /var/tmp/many; for i in $(seq 200); do mkdir -p /var/tmp/many/$i; for j in $(seq 50); do echo $j > /var/tmp/many/$i/$j; done; done; for i in $(seq 3000); do /usr/bin/true; done'; sleep 10; m after-3000-programs
r 'for i in $(seq 6000); do /usr/bin/true; done'; sleep 10; m after-6000-more; r 'sync; echo 2 > /proc/sys/vm/drop_caches'; sleep 3; m caches-given-back; sleep 60; m later
r 'journalctl -k --no-pager | grep -i "out of memory\|oom" | head -5; systemctl show -p NRestarts tw-sensor'
sudo pkill qemu
