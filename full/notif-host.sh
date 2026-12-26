gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
r 'dnf -y -q install glibc-langpack-fr >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8'; g install >/dev/null
a 'mkdir -p ~/.mozilla/firefox/ab12cd34.default-release ~/.config/google-chrome/Default ~/.ssh; echo x > ~/.mozilla/firefox/ab12cd34.default-release/logins.json; echo x > ~/.mozilla/firefox/ab12cd34.default-release/cookies.sqlite; echo x > ~/.config/google-chrome/Default/Cookies; echo x > ~/.ssh/id_ed25519; echo x > ~/.npmrc
  systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale'
r reboot; sleep 15; up; desk; sleep 30; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null; sleep 3; shot 10-desktop
echo "== language"; a 'systemctl --user is-active tracewarden-notify; P=$(systemctl --user show -p MainPID --value tracewarden-notify); tr "\0" "\n" < /proc/$P/environ | grep -E "^(LANG|LC_|HOME)"'
list(){ mon sendkey meta_l-v >/dev/null; sleep 3; shot $1; mon sendkey esc >/dev/null; sleep 2; }
list(){ mon sendkey meta_l-v >/dev/null; sleep 3; shot $1; mon sendkey esc >/dev/null; sleep 2; }
echo "== firefox, seen"; a 'cp /usr/bin/python3 ~/outil; ~/outil -c "import glob,os;open(glob.glob(os.path.expanduser(\"~/.mozilla/firefox/*/logins.json\"))[0]).read()"'; sleep 4; shot 11-firefox; list 12-one
echo "== chrome"; a 'cat ~/.config/google-chrome/Default/Cookies >/dev/null'; sleep 4; shot 14-chrome; sleep 1
echo "== group"; r 'useradd -m bob'; sleep 7; shot 15-accounts
echo "== ssh key, npm"; a 'cat ~/.ssh/id_ed25519 ~/.npmrc >/dev/null'; sleep 5; shot 16-ssh
echo "== list"; list 17-list
echo "== stopped"; r 'systemctl stop tw-core'; sleep 16; shot 18-stopped; r 'systemctl start tw-core tw-sensor'; sleep 6
echo "== learn"; a 'LANG=fr_FR.UTF-8 tracewarden learn stolen-secrets | head -4'
a 'journalctl --user -b -o cat -u tracewarden-notify --no-pager | tail -30'; sudo pkill qemu
