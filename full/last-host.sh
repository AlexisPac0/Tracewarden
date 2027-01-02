gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/last.sh root@127.0.0.1:/root/; scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm root@127.0.0.1:/root/
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
r 'dnf -y -q install glibc-langpack-fr >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8; bash /root/guest.sh install' | tail -5; a 'printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale; systemctl --user enable tracewarden-notify'; r reboot; sleep 15; up; desk; sleep 25; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 1; done
echo "######## last"; r 'bash /root/last.sh' & sleep 52; for i in 1 2 3 4; do shot n-$i; sleep 5; done; wait %1
a 'systemd-run --user --collect -q --unit=app tracewarden-app'; sleep 14; shot app; sudo pkill qemu
