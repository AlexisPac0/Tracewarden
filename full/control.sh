# control.sh PART : as root in the machine
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh); C=/etc/tracewarden/config.toml; D=/root/dl
gui(){ runuser -l alice -c "XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus WAYLAND_DISPLAY=wayland-0 DISPLAY=:0 XAUTHORITY=\$(ls /run/user/\$(id -u)/.mutter-Xwaylandauth* 2>/dev/null | head -1) setsid nohup $* >/tmp/gui.log 2>&1 &"; }
ps_(){ ps -eo pid=,user:12=,stat=,lstart=,args= | grep -iE "$1" | grep -vE "grep|control.sh|runuser|setsid|bash -c" | awk '{print "   ",$1,$2,$3,$9,$10,$11}'; }
list(){ $T status --json | jq -r '.pauses.latest[]|"  \(.tool) \(.role) \(.exe) \(.outcome) closed \(.closed) paused \(.paused)"' | sort | uniq -c; }
con(){ ss -Htnp state established 2>/dev/null | grep -iE "$1" | awk '{print "    tcp",$4,$5}'; }
n(){ echo "TW-NET-026 $(count TW-NET-026), TW-NET-027 $(count TW-NET-027), TW-RSP-009 $(count TW-RSP-009)"; }
case_fetch(){ mkdir -p $D; cd $D
  curl -sSLf --retry 3 -o teamviewer.rpm https://download.teamviewer.com/download/linux/teamviewer.x86_64.rpm; curl -sSLf --retry 3 -o rustdesk.rpm https://github.com/rustdesk/rustdesk/releases/download/1.4.6/rustdesk-1.4.6-0.x86_64.rpm
  curl -sSLf --retry 3 -o support.AppImage https://github.com/rustdesk/rustdesk/releases/download/1.4.6/rustdesk-1.4.6-x86_64.AppImage; chmod 755 support.AppImage; cp support.AppImage /home/alice/; chown alice: /home/alice/support.AppImage
  printf '[anydesk]\nname=AnyDesk\nbaseurl=http://rpm.anydesk.com/fedora/x86_64/\ngpgcheck=0\nrepo_gpgcheck=0\nenabled=1\n' > /etc/yum.repos.d/anydesk.repo; dnf -q list --available anydesk 2>&1 | tail -2; dnf -q download --destdir $D anydesk 2>&1 | tail -2; ls -la $D; }
case_before(){ dnf -y -q install $D/teamviewer.rpm 2>&1 | tail -3; systemctl is-active teamviewerd; ps_ teamviewer; }
case_start(){ sleep 25; n; $T status | grep -E "pauses|approved"; cat /var/lib/tracewarden-sensor/control.json 2>/dev/null || find / -xdev -name control.json 2>/dev/null; latest | head -4; systemctl restart teamviewerd; sleep 6; echo "after a restart of teamviewerd:"; ps_ teamviewerd; list; n; }
case_anydesk(){ local t=$(date +%s%N); dnf -y -q install $D/anydesk*.rpm 2>&1 | tail -3; systemctl start anydesk; sleep 8; systemctl is-active anydesk; ps_ anydesk; con anydesk; n; list; latest | head -4; $T pauses | tail -14
  echo "alice opens it:"; gui /usr/bin/anydesk; sleep 8; ps_ anydesk; list; n; }
case_approve(){ echo "alice may not:"; runuser -l alice -c "$T approve --tool AnyDesk; echo code \$?"; echo "a name that is none:"; $T approve --tool nginx --yes 2>&1 | head -c 300; echo; $T approve --tool AnyDesk </dev/null; echo "code $?"
  $T approve --tool AnyDesk --yes; echo "code $?"; sleep 2; ps_ anydesk; sleep 12; con anydesk; $T approve; systemctl restart anydesk; pkill -KILL -u alice anydesk; gui /usr/bin/anydesk; sleep 8; echo "started again:"; ps_ anydesk; con anydesk; n; $T status | grep approved; }
case_back(){ local id=$($T approve --json | jq -r '.list[]|select(.tool=="AnyDesk")|.id'); $T approve --remove $id; sleep 3; systemctl restart anydesk; sleep 6; echo "taken back, then started again:"; ps_ anydesk; n; }
case_rename(){ echo "RustDesk as support.AppImage"; gui ./support.AppImage; sleep 10; ps_ "rustdesk|support.App"; list | grep -i rust; latest | head -3; n; }
case_app(){ ps_ "rustdesk|support.App"; $T approve; list | grep -i rust; }
case_modes(){ printf '[control]\nmode = "simulate"\n' > $C; systemctl restart tw-core; sleep 4; $T status | grep pauses; dnf -y -q install $D/rustdesk.rpm 2>&1 | tail -2; $T approve --json | jq -r '.list[].id' | while read i; do $T approve --remove $i >/dev/null; done; sleep 2; systemctl restart rustdesk; sleep 8; echo "in a simulation:"; ps_ rustdesk; list | grep would; latest | head -3
  printf '[control]\nallow = ["RustDesk"]\n' > $C; systemctl restart tw-core; sleep 4; systemctl restart rustdesk; sleep 6; echo "allowed in the configuration:"; ps_ rustdesk; n
  printf '[control]\nallow = ["rustdeks"]\n' > $C; systemctl restart tw-core; sleep 3; systemctl is-active tw-core; journalctl -u tw-core -n 4 --no-pager -o cat | tail -3 | cut -c1-300
  printf '' > $C; systemctl reset-failed tw-core; systemctl restart tw-core; sleep 4; systemctl is-active tw-core; systemctl restart rustdesk; sleep 6; echo "by default:"; ps_ rustdesk; }
case_honest(){ local b=$(n); a 'timeout 60 firefox --headless --screenshot /home/alice/y.png https://www.wikipedia.org' >/dev/null 2>&1; ls /home/alice/y.png; a 'git clone -q --depth 1 https://github.com/psf/requests r2; python3 -m venv v2 && v2/bin/pip install -q requests; ssh -V; which vncviewer remmina gnome-remote-desktop' 2>&1 | head -5; dnf -y -q install remmina htop 2>&1 | tail -1; gui remmina; gui /usr/libexec/gnome-remote-desktop-daemon --help; sleep 6; ps_ "remmina|gnome-remote"; echo "$b"; n; }
case_reboot(){ systemctl enable anydesk rustdesk teamviewerd 2>/dev/null; systemctl reboot; }
case_end(){ sleep 20; echo "after the restart of the machine:"; ps_ "anydesk|rustdesk|teamviewerd"; list; n; latest | head -6; con "anydesk|rustdesk"; fired; cost; echo "refused by SELinux:"; denied; journalctl -b -u tw-core -u tw-act -u tw-sensor --no-pager -o cat | grep -aE "ERROR| WARN " | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head -12; }
case_$W
