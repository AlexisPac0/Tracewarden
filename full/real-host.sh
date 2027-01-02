gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
gh run download 52875588942 -n list -D /tmp/list; ls -la /tmp/list
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/theft.sh full/real.sh full/ui.py full/fake.py full/far.py /tmp/rpm/*.rpm root@127.0.0.1:/root/; scp $O -i $V/key -P 2222 /tmp/list/malicious-packages.txt root@127.0.0.1:/srv/list.txt
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/real.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }; type_(){ for c in $(echo $1 | fold -w1); do [ $c = - ] && c=minus; mon sendkey $c >/dev/null; sleep .1; done; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'chmod 644 /srv/list.txt; dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core psmisc zip nodejs npm >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
g install | tail -5; a 'systemctl --user enable tracewarden-notify; gsettings set org.gnome.desktop.interface toolkit-accessibility true'; r reboot; sleep 15; up; desk; sleep 30; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p start; p pk; p told; p choose; shot 1-real; p attack; p config; p honest; p days
open --show home; shot 2-proposal; ui text | grep -A3 "Depuis"; ui click '"Voir et choisir"'; sleep 3; shot 3-card; ui click '"Les arrêter pour de vrai"'; sleep 2; shot 4-asks; ui click '"Oui, les arrêter"'; sleep 5; shot 5-password; type_ correct-horse; mon sendkey ret >/dev/null; sleep 7; shot 6-done; p state; ui text | sed -n '/arrêté tout seul/,$p' | head -12
ui click '"Vérifier mes paquets"'; sleep 4; shot 7-packages; ui text | sed -n '/Paquets/,$p' | head -8; p end
sudo pkill qemu
