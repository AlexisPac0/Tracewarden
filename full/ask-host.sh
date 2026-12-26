gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }
g install >/dev/null; r 'setenforce 1; dnf -y -q install httpd >/dev/null 2>&1; echo SECRET=x > /var/www/html/.env; mkdir -p /var/www/html/uploads; echo x > /var/www/html/uploads/c99.php; restorecon -R /var/www; systemctl enable --now httpd; firewall-cmd -q --add-service=http --permanent; firewall-cmd -q --reload; findmnt -no FSTYPE,SOURCE /var/log -T /var/log; stat -c "%d %i" /var/log/httpd/access_log'
W8=http://127.0.0.1:8080; hit(){ for i in 1 2 3 4 5 6; do curl -s -o /dev/null "$W8/?id=1+union+select+$i"; done; curl -s -o /dev/null $W8/.env; curl -s -o /dev/null "$W8/uploads/c99.php?cmd=id"; }
hit; sleep 12; echo "== before"; g latest
for n in 1 2; do r reboot; sleep 15; up; sleep 45; echo "== after restart $n"; r 'stat -c "%d %i" /var/log/httpd/access_log; tracewarden status | grep "^web"'; g latest; done
hit; sleep 12; echo "== new attacks"; g latest
echo "== memory"; r 'for p in tw-core tw-sensor tw-act; do echo "$p $(grep -E "VmRSS|RssAnon" /proc/$(pidof $p)/status | tr -s "\t " " " | tr "\n" " ") cgroup $(( $(systemctl show -p MemoryCurrent --value $p)/1048576 )) MB"; grep -E "^(anon|file|slab|slab_reclaimable) " /sys/fs/cgroup/system.slice/$p.service/memory.stat | tr "\n" " "; echo; done'
sudo pkill qemu
