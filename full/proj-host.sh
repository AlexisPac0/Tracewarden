gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2 60G; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/proj.sh full/ui.py /tmp/rpm/*.rpm root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/proj.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'growpart /dev/vda $(lsblk -no PARTN $(findmnt -no SOURCE / | sed "s/\[.*//")) ; btrfs filesystem resize max /; dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'
g install | tail -5; a 'systemctl --user enable tracewarden-notify; gsettings set org.gnome.desktop.interface toolkit-accessibility true'; r reboot; sleep 15; up; desk; sleep 30; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p get; p honest; shot 1-honest; p command; p attack & sleep 20; shot 2-vscode; sleep 15; shot 2-notif; wait; p approve; p decoy & sleep 75; shot 2c-decoys; wait; p tell
echo "== the button"; open --show machine; ui click '"Vérifier mes projets"'; sleep 6; ui text | grep -A60 -i "^.*Projets" | head -70; shot 3-button
sudo pkill qemu
