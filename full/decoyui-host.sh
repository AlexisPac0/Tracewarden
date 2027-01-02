gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh full/ui.py root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }; type_(){ for c in $(echo $1 | fold -w1); do [ $c = - ] && c=minus; mon sendkey $c >/dev/null; sleep .1; done; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core >/tmp/more.log 2>&1; tail -2 /tmp/more.log; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'; g install >/dev/null
a 'systemctl --user enable tracewarden-notify; for d in Desktop Downloads Templates Music Pictures Videos Projects Public; do rmdir ~/$d; done; LANG=fr_FR.UTF-8 xdg-user-dirs-update --force; ls ~; gsettings set org.gnome.desktop.interface toolkit-accessibility true'
r reboot; sleep 15; up; desk; sleep 40; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
echo "== the button"; open --show machine; ui text | grep -i -A3 "piège"; shot 1-none; ui click '"Poser les pièges"'; sleep 3; ui text | grep -iE "piège|mots de passe|rootkey|cle privee"; shot 2-put; a 'ls -la ~/Documents ~/Téléchargements'; sleep 40
echo "== a script opens one"; a 'cp /usr/bin/python3 /dev/null; echo "import glob,os;[open(f).read() for f in glob.glob(os.path.expanduser(\"~/*/*.txt\"))]" > ~/look.py; python3 ~/look.py'; sleep 5; shot 3-notification; a 'tracewarden status --json' | jq -r '.alerts.latest[]|"\(.seq) \(.feature) \(.title)"' | head -4
S=$(a 'tracewarden status --json' | jq -r '[.alerts.latest[]|select(.feature=="TW-DEC-002")][0].seq'); open --show alert/$S; ui text | head -40; shot 4-alert
echo "== it is normal"; ui click '"C’est normal"'; sleep 2; ui text | grep -i "faux secrets"; ui click '"Oui, c’est à moi"'; sleep 5; type_ correct-horse; mon sendkey ret >/dev/null; sleep 6; a 'tracewarden approve'
r 'systemctl restart tw-sensor'; sleep 15; B=$(g count TW-DEC-002); a 'python3 ~/look.py'; sleep 5; echo "after: $B then $(g count TW-DEC-002)"
echo "== a file in the way, then removed"; open --show machine; ui click '"Enlever les pièges"'; sleep 3; a 'ls ~/Documents ~/Téléchargements; echo mine > ~/Documents/"mots de passe.txt"'; ui click '"Poser les pièges"'; sleep 3; ui text | grep -iE "fonctionné|file of yours|manquent|mots de passe"; shot 5-in-the-way; a 'cat ~/Documents/mots*; ls ~/Documents'
sudo pkill qemu
