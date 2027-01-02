qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
a 'printf "yes" > ~/.config/gnome-initial-setup-done'; r reboot; sleep 12; up
for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && break; sleep 3; done; sleep 25; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null
r 'dnf -y -q install python3-gobject gstreamer1-plugins-base pipewire-gstreamer >/dev/null 2>&1; rpm -q kmscon; for p in $(pgrep kmscon) $(pgrep -f udev-worker) $(pgrep systemd-udevd); do readlink /proc/$p/exe; done | sort | uniq -c; ls -l /usr/bin/kmscon /usr/libexec/kmscon/* 2>&1 | head'
shot 70-desk
echo "== GNOME records by itself"; mon sendkey ctrl-alt-shift-r >/dev/null; sleep 3; shot 71-ui; mon sendkey ret >/dev/null; sleep 5; a 'bash -s' < full/pw.sh; shot 72-rec; mon sendkey ctrl-alt-shift-r >/dev/null; sleep 4; a 'ls ~/Videos/* 2>&1 | head -3'
echo "== through the portal"; a 'cat > ~/c.py; systemd-run --user --collect -q --unit=cast python3 ~/c.py' < full/cast2.py; sleep 6; shot 73-portal; mon sendkey tab >/dev/null; mon sendkey spc >/dev/null; sleep 1; shot 74-chosen; mon sendkey ret >/dev/null; sleep 5; shot 75-shared; a 'journalctl --user -u cast -o cat --no-pager | tail -5'; a 'bash -s' < full/pw.sh
sudo pkill qemu
