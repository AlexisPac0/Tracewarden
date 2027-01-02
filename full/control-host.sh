gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/control.sh full/ui.py root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/control.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }; type_(){ for c in $(echo $1 | fold -w1); do [ $c = - ] && c=minus; mon sendkey $c >/dev/null; sleep .1; done; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core fuse-libs jq >/tmp/more.log 2>&1; tail -2 /tmp/more.log; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
p fetch; p before
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm root@127.0.0.1:/root/; g install | tail -16
a 'systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale; gsettings set org.gnome.desktop.interface toolkit-accessibility true; id'
p start
r reboot; sleep 15; up; desk; sleep 40; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p anydesk; shot 10-anydesk; p approve; shot 11-approved; p back
p rename; shot 12-rename; open --show machine; ui text | head -40; shot 13-stopped; ui click '"Autoriser RustDesk"'; sleep 2; shot 14-ask; ui click '"Oui, l’autoriser"'; sleep 5; shot 15-password; type_ correct-horse; mon sendkey ret >/dev/null; sleep 8; shot 16-allowed; p app
open --show alerts; ui text | head -30; shot 17-alerts
p modes; p honest; p reboot; sleep 25; up; desk; p end; shot 20-end
sudo pkill qemu
