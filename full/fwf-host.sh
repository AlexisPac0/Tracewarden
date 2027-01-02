gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/fwf.sh full/uia.py root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/fwf.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ local app=$1; shift; a "APP=$app python3 /usr/local/lib/uia.py $*"; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core jq >/tmp/more.log 2>&1; tail -2 /tmp/more.log; localectl set-locale LANG=fr_FR.UTF-8; cp /root/uia.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm root@127.0.0.1:/root/; g install | tail -6
a 'systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale; gsettings set org.gnome.desktop.interface toolkit-accessibility true; id'
r reboot; sleep 15; up; desk; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p start; p stop & sleep 5; shot 30-notified; wait; p restart; p dbus; p open; p nft; p other; p honest
open --show alerts; ui tracewarden text | head -40; shot 31-alerts
p off; r reboot; sleep 15; up; desk; p after; r reboot; sleep 15; up; p end; sudo pkill qemu
