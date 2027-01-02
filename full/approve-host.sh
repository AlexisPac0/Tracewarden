gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh full/approve.sh full/ui.py full/cast.py root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ r "bash /root/approve.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }; type_(){ for c in $(echo $1 | fold -w1); do [ $c = - ] && c=minus; mon sendkey $c >/dev/null; sleep .1; done; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core gstreamer1-plugins-base pipewire-gstreamer >/tmp/more.log 2>&1; tail -2 /tmp/more.log; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /root/cast.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'; g install >/dev/null
a 'systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale; gsettings set org.gnome.desktop.interface toolkit-accessibility true; id'
r reboot; sleep 15; up; desk; sleep 40; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null
p start; p first; sleep 2; shot 10-notification
echo "== the button"; open --show alert/$(a "tracewarden status --json" | python3 -c "import json,sys;print([x for x in json.load(sys.stdin)[\"alerts\"][\"latest\"] if x[\"feature\"]==\"TW-PHY-015\"][0][\"seq\"])"); ui text; shot 11-alert; ui click '"C’est normal"'; sleep 2; shot 12-asks; ui click '"Oui, c’est à moi"'; sleep 5; shot 13-password; a 'tail -c 300 /etc/tracewarden/approvals.json 2>&1'
echo "== a wrong password, then none"; type_ wrong; mon sendkey ret >/dev/null; sleep 5; shot 14-wrong; mon sendkey esc >/dev/null; sleep 4; shot 15-declined; ui text | grep -i "chang"
echo "== the right one"; ui click '"Oui, c’est à moi"'; sleep 5; type_ correct-horse; mon sendkey ret >/dev/null; sleep 6; shot 16-done
p after; sleep 2; shot 17-notification
echo "== the list, and it is taken back"; open --show machine; ui text | tail -30; shot 18-machine; ui click '"Retirer"'; sleep 4; shot 19-password; type_ correct-horse; mon sendkey ret >/dev/null; sleep 6; shot 20-back; a 'tracewarden approve'
echo "== who records the screen"; a 'systemd-run --user --collect -q --unit=cast python3 /usr/local/lib/cast.py 90'; sleep 5; a 'tracewarden capture'; open --show machine; shot 21-cast; ui click '"cast.py"'; sleep 1; ui click '"Oui, c’est à moi"'; sleep 4; shot 22-cast; type_ correct-horse; mon sendkey ret >/dev/null; sleep 5; shot 23-cast; a 'tracewarden approve; tracewarden capture'
p cli; p end; a 'journalctl --user -b -o cat -u tracewarden-notify --no-pager | tail -5'
sudo pkill qemu
