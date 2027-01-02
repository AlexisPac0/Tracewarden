gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh full/leave.sh full/reads.py root@127.0.0.1:/root/
g(){ r "bash /root/guest.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && return; sleep 3; done; echo "NO DESKTOP"; }
r 'dnf -y -q install glibc-langpack-fr >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8; cp /root/reads.py /usr/local/lib/; chmod 644 /usr/local/lib/reads.py'; g install >/dev/null
r 'dnf -y -q install gh awscli2 podman ansible-core python3-paramiko rclone restic deja-dup cargo filezilla >/tmp/more.log 2>&1; tail -2 /tmp/more.log; rpm -q gh awscli2 podman ansible-core rclone restic cargo filezilla
  rpm --import https://packages.microsoft.com/keys/microsoft.asc; printf "[code]\nname=code\nbaseurl=https://packages.microsoft.com/yumrepos/vscode\nenabled=1\ngpgcheck=1\ngpgkey=https://packages.microsoft.com/keys/microsoft.asc\n" > /etc/yum.repos.d/vscode.repo; dnf -y -q install code >/dev/null 2>&1; rpm -q code'
a 'systemctl --user enable tracewarden-notify; printf "yes" > ~/.config/gnome-initial-setup-done; echo fr_FR > ~/.config/user-dirs.locale'
r reboot; sleep 15; up; desk; sleep 30; mon sendkey esc >/dev/null; sleep 2; mon sendkey esc >/dev/null
r 'bash /root/leave.sh honest'; shot 40-honest
r 'bash /root/leave.sh thief'; shot 41-after
a 'systemd-run --user --collect -q --unit=app tracewarden-app'; sleep 14; shot 42-app
a 'cat ~/.ssh/config >/dev/null 2>&1; journalctl --user -b -o cat -u tracewarden-notify --no-pager | tail -5'
sudo pkill qemu
