gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm; sha256sum /tmp/rpm/*
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/up40.sh full/uia.py root@127.0.0.1:/root/
p(){ echo "######## $1"; r "bash /root/up40.sh $*"; }
r 'dnf -y -q install jq glibc-langpack-fr >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8'
gh release download v0.4.0 -R AlexisPac0/Tracewarden -p '*.rpm' -D /tmp/old; ls -R /tmp/old | head; r 'mkdir -p /root/old'; scp $O -i $V/key -P 2222 $(find /tmp/old -name '*.rpm') root@127.0.0.1:/root/old/; p old; r 'tracewarden decoys put' | head -3; p mine; scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm root@127.0.0.1:/root/; p new; p mine2; r reboot; sleep 15; up; p after
for i in $(seq 40); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && break; sleep 3; done; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
a 'systemd-run --user --collect -q --unit=app1 tracewarden-app'; sleep 14; shot 50-home; p back; p remove; sudo pkill qemu
