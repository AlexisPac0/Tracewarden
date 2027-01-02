gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/five.sh full/pkg-make.py full/ui.py /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/five.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core psmisc nodejs npm git python3-pip >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /root/pkg-make.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
g install | tail -5
a 'systemctl --user enable tracewarden-notify; gsettings set org.gnome.desktop.interface toolkit-accessibility true'; r reboot; sleep 15; up; desk; sleep 30; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p packages; shot 1-notification; p honest; p assistant; shot 2-assistant; p report
open --show alert/$(r "tracewarden status --json | jq -r '[.alerts.latest[]|select(.feature==\"TW-SUP-001\")][0].seq'"); shot 3-alert; ui click '"Signaler une fausse alerte"'; sleep 3; shot 4-report; ui text | tail -25; ui click '"Ouvrir la page de GitHub"'; sleep 20; shot 5-page
open --show machine; ui text | grep -n -i paquet; shot 6-machine
p daily; shot 7-daily; p tell; sudo pkill qemu
