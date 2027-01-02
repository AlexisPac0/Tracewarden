qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
a 'printf "yes" > ~/.config/gnome-initial-setup-done'; desk; sleep 20; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null
scp $O -i $V/key -P 2222 full/probe.sh full/cast.py root@127.0.0.1:/root/
r 'bash /root/probe.sh first' ; r 'bash /root/probe.sh trace >/tmp/trace.out 2>&1 &' ; sleep 12
mon device_add usb-kbd,id=kb2,bus=x.0; sleep 6; mon device_del kb2; sleep 3
r 'udevadm trigger; udevadm settle; chvt 3; sleep 3; chvt 1; chvt 2; sleep 3; loginctl lock-sessions; sleep 4; loginctl unlock-sessions; sleep 2; timeout 5 libinput list-devices >/dev/null; timeout 3 evtest --query /dev/input/event0 EV_KEY KEY_A'
a 'timeout 20 firefox --headless --screenshot ~/x.png https://example.com >/dev/null 2>&1'; r 'systemctl restart systemd-udevd systemd-logind bluetooth upower power-profiles-daemon fwupd 2>&1; fwupdmgr get-devices >/dev/null 2>&1; sleep 8; pkill -INT bpftrace; sleep 3; sort /tmp/trace.out | uniq -c | sort -rn | head -60'
shot 60-desk
echo "== GNOME records the screen by itself"; mon sendkey ctrl-alt-shift-r >/dev/null; sleep 3; shot 61-ui; mon sendkey ret >/dev/null; sleep 5; a 'bash -s' < full/pw.sh; mon sendkey ctrl-alt-shift-r >/dev/null; sleep 4
echo "== a program asks GNOME directly"; a 'cp /dev/stdin ~/cast.py; systemd-run --user --collect -q --unit=cast python3 ~/cast.py; sleep 6; journalctl --user -u cast -o cat --no-pager | tail -5' < full/cast.py; a 'bash -s' < full/pw.sh; shot 62-cast
sudo pkill qemu
