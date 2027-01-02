gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm; sha256sum /tmp/rpm/*.rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
click(){ sudo python3 full/qmp.py $*; }
app(){ a 'pgrep -a tracewarden-app | cut -c1-90; systemctl --user list-units --no-legend "run-*.service" | cut -c1-90'; }
r 'dnf -y -q install glibc-langpack-fr >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8; rpm -q libnotify gnome-shell gtk3 mutter'; g install >/dev/null
a 'mkdir -p ~/.mozilla/firefox/ab12cd34.default-release ~/.config/google-chrome/Default ~/.ssh; echo x > ~/.mozilla/firefox/ab12cd34.default-release/logins.json; echo x > ~/.config/google-chrome/Default/Cookies; echo x > ~/.ssh/id_ed25519; echo x > ~/.npmrc
  systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale'
r reboot; sleep 15; up; desk; sleep 30; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null; sleep 3
echo "== 1 a click, the application is closed"; a 'cat ~/.ssh/id_ed25519 >/dev/null'; sleep 4; shot 30-banner; a 'pgrep -a notify-send | cut -c1-60'; app; click 720 80; sleep 7; shot 31-opened; app
echo "== 2b behind another window, then minimised"; a 'systemd-run --user --quiet gnome-text-editor'; sleep 5; a 'cat ~/.config/google-chrome/Default/Cookies >/dev/null'; sleep 4; shot 33-banner; click 720 80; sleep 4; shot 34-front; app
mon sendkey meta_l-h >/dev/null; sleep 2; r 'useradd -m bob'; sleep 6; shot 36-banner; click 720 80; sleep 4; shot 37-back; app
echo "== 4 from the list"; a 'cat ~/.npmrc >/dev/null'; sleep 5; a 'cat ~/.config/google-chrome/Default/Cookies >/dev/null'; sleep 5; mon sendkey meta_l-v >/dev/null; sleep 3; shot 38-list; click 560 225; sleep 4; shot 39-older; app; mon sendkey esc >/dev/null
echo "== 5 closed again, then the menu, twice"; a 'pkill tracewarden-app'; sleep 2; a 'export $(tr "\0" "\n" < /proc/$(pgrep -x gnome-shell | head -1)/environ | grep -aE "^(DBUS_|XDG_RUNTIME|WAYLAND|DISPLAY)" | xargs); gtk-launch tracewarden-app >/dev/null 2>&1 </dev/null; sleep 6; gtk-launch tracewarden-app >/dev/null 2>&1 </dev/null; sleep 3'; shot 40-menu; app
echo "== 5b five starts at once"; a 'pkill tracewarden-app'; sleep 2; a 'export $(tr "\0" "\n" < /proc/$(pgrep -x gnome-shell | head -1)/environ | grep -aE "^(DBUS_|XDG_RUNTIME|WAYLAND|DISPLAY)" | xargs); for i in 1 2 3 4 5; do systemd-run --user --quiet --collect /usr/bin/tracewarden-app --show alerts; done; sleep 8'; app
echo "== 6 what waits"; a 'ps -o pid,rss,args -C notify-send | cut -c1-80; journalctl --user -b -o cat -u tracewarden-notify --no-pager | tail -20; journalctl --user -b -o cat _COMM=tracewarden-app --no-pager | tail -20'; r 'journalctl -b -o short --no-pager | grep -i "avc.*tracewarden\|avc.*notify" | tail'
sudo pkill qemu
