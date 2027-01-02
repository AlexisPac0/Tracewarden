gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh full/theft.sh full/ui.py full/fake.py full/far.py root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }; p(){ echo "######## $1"; r "bash /root/theft.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
ui(){ a "python3 /usr/local/lib/ui.py $*"; }; type_(){ for c in $(echo $1 | fold -w1); do [ $c = - ] && c=minus; mon sendkey $c >/dev/null; sleep .1; done; }
open(){ a 'pkill tracewarden-app; sleep 1; systemd-run --user --collect -q --setenv=GTK_A11Y=atspi --setenv=GNOME_ACCESSIBILITY=1 --unit=app$RANDOM tracewarden-app '"$*"; sleep 12; }
r 'dnf -y -q install glibc-langpack-fr python3-gobject at-spi2-core >/tmp/more.log 2>&1; tail -2 /tmp/more.log; localectl set-locale LANG=fr_FR.UTF-8; cp /root/ui.py /usr/local/lib/; chmod 644 /usr/local/lib/*.py'; g install >/dev/null
a 'systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale; gsettings set org.gnome.desktop.interface toolkit-accessibility true; id'
r reboot; sleep 15; up; desk; sleep 40; for i in 1 2 3; do mon sendkey esc >/dev/null; sleep 2; done
p start; p simulated; p real; p honest; p loop; sleep 2; shot 10-notification
open --show machine; ui text | head -30; shot 11-stopped; p resume
p loop; open --show machine; ui click '"Laisser continuer"'; sleep 3; r 'ps -o stat= -p $(pgrep -f "fake.py loop" | head -1)'; r 'pkill -KILL -f "fake.py loop"'
p loop; open --show machine; ui click '"Fermer le programme"'; sleep 2; r 'pgrep -f "[f]ake.py loop" || echo ended'
p cut
open --show home; shot 20-home; p ui; sleep 9; shot 21-cut; sleep 11; shot 22-password; type_ wrong; mon sendkey ret >/dev/null; sleep 5; mon sendkey esc >/dev/null; sleep 4; shot 23-declined; sleep 16; type_ correct-horse; mon sendkey ret >/dev/null; sleep 6; shot 24-back; sleep 30; up; p uilog
p reboot; sleep 25; up; sleep 20; p end
sudo pkill qemu
