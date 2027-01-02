gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/stop.sh full/ui.py /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/stop.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }; type_(){ for c in $(echo $1 | fold -w1); do [ $c = - ] && c=minus; mon sendkey $c >/dev/null; sleep .1; done; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core psmisc >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
g install | tail -5; a 'systemctl --user enable tracewarden-notify; gsettings set org.gnome.desktop.interface toolkit-accessibility true'; r reboot; sleep 15; up; desk; sleep 30; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p far; p family; p root; p over
p ui; open --show alert/$(r cat /tmp/uiseq); shot 1-alert; ui click '"Arrêter ui3"'; sleep 3; shot 2-stopped; ui text | sed -n '/Il est en pause/,$p' | head -8; p see
ui click '"Laisser continuer"'; sleep 2; p see; shot 3-goeson; open --show machine; ui text | grep -A3 ui3; open --show alert/$(r cat /tmp/uiseq); ui click '"Arrêter ui3"'; sleep 3; ui click '"Fermer le programme"'; sleep 2; p see; shot 4-ended
p uiroot; open --show alert/$(r cat /tmp/uiseq); ui click '"Arrêter bash"'; sleep 5; shot 5-password; type_ correct-horse; mon sendkey ret >/dev/null; sleep 6; shot 6-root; p see; ui click '"Laisser continuer"'; sleep 5; shot 7-password; type_ correct-horse; mon sendkey ret >/dev/null; sleep 5; p see; shot 8-goeson
p tell
sudo pkill qemu
