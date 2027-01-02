gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/clean.sh full/ui.py /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "[ -e /root/clean.sh ] || cp /root/clean.keep /root/clean.sh; bash /root/clean.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }; type_(){ for c in $(echo $1 | fold -w1); do [ $c = - ] && c=minus; mon sendkey $c >/dev/null; sleep .1; done; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core psmisc cronie nodejs npm >/dev/null 2>&1; systemctl enable -q --now crond; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
g install | tail -5; r cp /root/clean.sh /root/clean.keep; a 'systemctl --user enable tracewarden-notify; gsettings set org.gnome.desktop.interface toolkit-accessibility true'; r reboot; sleep 15; up; desk; sleep 30; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p all; r reboot; sleep 15; up; desk; p after; p back; p system; p trap; p npm; p noise
p ui; open --show alert/$(r cat /tmp/uiseq); ui click '"Arrêter ce programme"'; sleep 3; ui click '"Chercher ce qui le relancerait"'; sleep 4; shot 1-looked; ui text | sed -n '/Ce qui le relancerait/,$p' | head -30; ui click '"de côté"'; sleep 5; shot 2-password; type_ correct-horse; mon sendkey ret >/dev/null; sleep 6; shot 3-done; p seeui
open --show machine; shot 4-list; ui text | sed -n '/mis de côté/,$p' | head -20; ui click '"Remettre"'; sleep 2; ui click '"Remettre"'; sleep 3; shot 5-back; p seeui
p tell
sudo pkill qemu
