gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/ext.sh full/uia.py root@127.0.0.1:/root/; scp $O -i $V/key -P 2222 full/ext.mjs alice@127.0.0.1:/tmp/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/ext.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ local app=$1; shift; a "APP=$app python3 /usr/local/lib/uia.py $*"; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core jq >/tmp/more.log 2>&1; tail -2 /tmp/more.log; localectl set-locale LANG=fr_FR.UTF-8; cp /root/uia.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
p fetch; p before
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm root@127.0.0.1:/root/; r 'rm -f /root/chrome.rpm'; g install | tail -16
a 'systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale; gsettings set org.gnome.desktop.interface toolkit-accessibility true; id'
p start; r reboot; sleep 15; up; desk; r 'gsettings --version >/dev/null'; sleep 40; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p dev & sleep 28; shot 10-notified; wait; shot 11-dev
p again; p policy; shot 12-policy
p store; sleep 25; shot 13-ff; ui firefox click "'Continue'"; sleep 6; shot 14-ff; ui firefox click "'Add'"; sleep 8; shot 15-ff; p see
p store3; sleep 25; shot 16-gc; ui chrome click "'Ajouter à Chrome'"; sleep 8; shot 17-gc; ui chrome click "\"Ajouter l'extension\"" || ui chrome click "'Ajouter'"; sleep 10; shot 18-gc; p see
p cost; p restart; a 'pkill chrome; pkill firefox'; open --show alerts; ui tracewarden text | head -60; shot 19-alerts
p end; sudo pkill qemu
