gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm; sha256sum /tmp/rpm/*.rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
click(){ sudo python3 full/qmp.py $*; }
app(){ a 'pgrep -a tracewarden-app | cut -c1-90; systemctl --user list-units --no-legend "run-*.service" | cut -c1-90'; }
g install; r 'tracewarden --version; ls /usr/share/licenses/tracewarden; rpm -q tracewarden tracewarden-app'
a 'mkdir -p ~/.config; systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done'
r reboot; sleep 15; up; desk; sleep 30; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null; sleep 3
echo "== pictures"; r 'useradd -m bob'; sleep 6; shot 50-banner; click 720 80; sleep 8; shot 51-opened; app
a 'pkill tracewarden-app'; sleep 1; a 'systemd-run --user --quiet /usr/bin/tracewarden-app'; sleep 8; shot 52-home; r 'tracewarden status | head -12'
sudo pkill qemu
