gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh full/watch.sh full/cast.py full/cast2.py root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject gstreamer1-plugins-base pipewire-gstreamer evtest libinput-utils fido2-tools brltty obs-studio >/tmp/more.log 2>&1; tail -2 /tmp/more.log; localectl set-locale LANG=fr_FR.UTF-8; cp /root/cast*.py /usr/local/lib/; chmod 644 /usr/local/lib/cast*.py'; g install >/dev/null
a 'systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale'
r reboot; sleep 15; up; desk; sleep 40; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null
r 'bash /root/watch.sh start'
echo "== a keyboard is plugged in"; mon device_add usb-kbd,id=k1,bus=x.0; sleep 12; r 'bash /root/watch.sh plugged'; for i in a b c spc ret; do mon sendkey $i >/dev/null; done
r 'bash /root/watch.sh honest'
r 'bash /root/watch.sh keys'; shot 80-keys
echo "== the screen: GNOME records by itself"; a 'systemd-run --user --collect -q --unit=seen tracewarden watch'; sleep 3
mon sendkey ctrl-alt-shift-r >/dev/null; sleep 3; mon sendkey ret >/dev/null; sleep 5; a 'tracewarden capture'; mon sendkey ctrl-alt-shift-r >/dev/null; sleep 4
echo "== a script asks GNOME directly"; a 'systemd-run --user --collect -q --unit=cast python3 /usr/local/lib/cast.py'; sleep 5; a 'tracewarden capture; tracewarden capture --json | tr -d "\n "'; echo; shot 81-direct; a 'systemd-run --user --collect -q --unit=app tracewarden-app'; sleep 14; shot 82-app; sudo python3 full/qmp.py 380 260; sleep 4; shot 83-now; a 'systemctl --user stop app'; sleep 14; a 'tracewarden capture'
echo "== through the portal, with a click"; a 'systemd-run --user --collect -q --unit=cast2 python3 /usr/local/lib/cast2.py'; sleep 7; shot 84-portal; sudo python3 full/qmp.py 1005 239; sleep 6; a 'journalctl --user -u cast2 -o cat --no-pager | tail -4; tracewarden capture'; a 'bash -s' < full/pw.sh; shot 85-shared; sleep 5
echo "== what watch said"; a 'journalctl --user -u seen -o cat --no-pager | cut -c1-240'; echo "== and the notifications"; a 'journalctl --user -b -o cat -u tracewarden-notify --no-pager | tail -5'
r 'bash /root/watch.sh end'
sudo pkill qemu
