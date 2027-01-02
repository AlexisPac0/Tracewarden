gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name "*.rpm" -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2
# A USB stick made by the kernel of this machine, to give a composite one to the other.
qemu-img create -q -f raw $V/stick.img 64M; qemu-img create -q -f raw $V/stick2.img 64M
( mkdir -p /tmp/hcd; cd /tmp/hcd; K=v$(uname -r | cut -d. -f1,2); curl -sSfL -o dummy_hcd.c https://raw.githubusercontent.com/torvalds/linux/$K/drivers/usb/gadget/udc/dummy_hcd.c && echo 'obj-m += dummy_hcd.o' > Makefile &&
  make -s -C /lib/modules/$(uname -r)/build M=$PWD modules 2>&1 | tail -3; sudo modprobe udc-core; sudo modprobe usbcore; sudo insmod dummy_hcd.ko && ls /sys/class/udc )
cp full/gadget.sh /tmp/
boot $V/os.qcow2; r 'mkdir -p /root/lab'; scp $O -i $V/key -P 2222 /tmp/rpm/*.rpm full/guest.sh root@127.0.0.1:/root/ ; scp $O -i $V/key -P 2222 full/lab.c root@127.0.0.1:/root/lab/lab.c; r 'echo "obj-m += lab.o" > /root/lab/Makefile'
g(){ r "bash /root/guest.sh $*"; }
desk(){ for i in $(seq 60); do a 'systemctl --user is-active graphical-session.target' 2>/dev/null | grep -q ^active && { echo "desktop after $((i*3)) s"; return; }; sleep 3; done; echo "NO DESKTOP"; r 'journalctl -b -u gdm --no-pager | tail -20'; }
desk; sleep 10; shot 01-desktop
echo "=== install"; r 'dnf -y -q install glibc-langpack-fr zip words >/dev/null 2>&1; localectl set-locale LANG=fr_FR.UTF-8'; g install
a 'systemctl --user enable tracewarden-notify'; r reboot; sleep 15; up; desk
echo "=== quiet"; a 'groups; systemctl --user is-active tracewarden-notify; tracewarden status | head -3'; sleep 150; g quiet; shot 02-quiet
echo "=== normal use"; time g honest; g quiet
echo "=== tools, before"; g tools
app(){ a 'systemd-run --user --collect -q --unit=app tracewarden-app'; sleep 14; shot $1; }
app 03-app-quiet; a 'systemctl --user stop app'
echo "=== attacks"; (ncat -lk 0.0.0.0 4444 >/tmp/shell.log 2>&1 </dev/null &) ; (sleep 78; for i in 1 2 3 4 5 6; do shot 04-notification-$i; sleep 9; done) & g attack; echo "the shell said: $(head -c 200 /tmp/shell.log)"
# tryh RULE "what" command… : the same, from this machine
tryh(){ local rule=$1 what=$2 b n s=$SECONDS; shift 2; b=$(g count $rule); "$@" >/tmp/oh 2>&1; for i in $(seq 30); do n=$(g count $rule); [ "$n" -gt "$b" ] && { echo "OK    $rule  $((SECONDS-s)) s  $what"; return; }; sleep 1; done; echo "MISS  $rule  $what  [$(tail -c 200 /tmp/oh | tr '\n' ' ')]"; }
W8=http://127.0.0.1:8080
get(){ curl -s -o /dev/null -w '%{http_code} ' "$@"; }
echo "== the site, from another machine"
tryh TW-SVC-001 "injections" eval 'for i in 1 2 3 4 5 6; do get "$W8/?id=1+union+select+$i"; done'
tryh TW-SVC-009 "a file of secrets was given" get $W8/.env
tryh TW-SVC-010 "a web shell answers" get "$W8/uploads/c99.php?cmd=id"
tryh TW-SVC-002 "many pages that do not exist" eval 'for i in $(seq 40); do get $W8/nothing$i; done'
r 'printf "<Location /admin>\nAuthType Basic\nAuthName x\nAuthUserFile /etc/httpd/none\nRequire valid-user\n</Location>\n" > /etc/httpd/conf.d/tw.conf; touch /etc/httpd/none; systemctl reload httpd'
tryh TW-SVC-011 "many wrong passwords" eval 'for i in $(seq 14); do get -u admin:x$i $W8/admin; done'
echo "== SSH, from another machine"
printf '#!/bin/sh\necho wrong$$\n' > /tmp/wrong; printf '#!/bin/sh\necho correct-horse\n' > /tmp/right; chmod +x /tmp/wrong /tmp/right
pw(){ DISPLAY=:0 SSH_ASKPASS=$1 SSH_ASKPASS_REQUIRE=force setsid ssh $O -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=3 -p 2222 alice@127.0.0.1 id; }
tryh TW-IDN-001 "wrong passwords" eval 'for i in 1 2 3; do pw /tmp/wrong; sleep 1; done'
B=$(g count TW-IDN-013); sleep 32; tryh TW-IDN-002 "then the right one" pw /tmp/right; cat /tmp/oh; echo "TW-IDN-013: $B then $(g count TW-IDN-013)"
echo "== USB"
tryh TW-PHY-001 "a stick" eval 'mon "drive_add 0 if=none,id=d1,file=$V/stick.img,format=raw"; mon "device_add usb-storage,drive=d1,id=stick,serial=TWSTICK0001,bus=x.0"'
tryh TW-PHY-013 "a keyboard" mon device_add usb-kbd,id=kbd2,serial=KBD2,bus=x.0
tryh TW-PHY-014 "a stick that types" eval 'sudo sed -i "s#/mnt/vm/stick2.img#$V/stick2.img#" /tmp/gadget.sh; sudo bash /tmp/gadget.sh evil; mon device_add usb-host,id=g,vendorid=0x1209,productid=0x7777,bus=x.0'
r 'tracewarden devices'
shot 05-after; app 06-app-alerts; a 'systemctl --user stop app'
echo "=== ransomware"; scp $O -i $V/key -P 2222 full/noise.py root@127.0.0.1:/usr/local/lib/noise.py; r 'chmod 644 /usr/local/lib/noise.py; cp -a /home/alice/Documents /root/keep'
tryh TW-FIL-007 "files are encrypted" a 'python3 /usr/local/lib/noise.py ~/Documents'; cat /tmp/oh; r 'tracewarden pauses'
r 'rm -rf /home/alice/Documents; cp -a /root/keep /home/alice/Documents; printf "[ransomware]\nmode = \"pause\"\n" > /etc/tracewarden/config.toml; systemctl restart tw-core; sleep 25'
a 'nohup python3 /usr/local/lib/noise.py ~/Documents slow > /tmp/noise.log 2>&1 & sleep 25; echo "state: $(ps -o stat=,cmd= -C python3 | grep noise)"; cat /tmp/noise.log; echo "saved: $(ls ~/Documents | grep -vc locked) of 60"'; r 'tracewarden pauses; pkill -KILL -f noise.py'; shot 07-ransomware
echo "=== profile"; tryh TW-SELF-011 "the settings change" r 'tracewarden profile server --set'; cat /tmp/oh; r 'cat /etc/tracewarden/config.toml; systemctl restart tw-core; sleep 5; tracewarden status | grep profile; tracewarden profile; ls -lZ /etc/tracewarden/config.toml'
tryh TW-NET-002 "a new port, on a server" a 'cp /usr/bin/python3 ~/tw-py; nohup ~/tw-py -m http.server 8766 >/dev/null 2>&1 &'; r "tracewarden status --json | jq -r '.alerts.latest[]|select(.feature==\"TW-NET-002\")|.severity' | tail -1"
app 08-app-server; a 'systemctl --user stop app'; r 'tracewarden profile lab --set; systemctl restart tw-core; sleep 3; tracewarden profile | head -8; tracewarden profile pc --set; systemctl restart tw-core'
r 'rm -f /home/alice/.local/share/keyrings/login.keyring'
echo "=== hunt after all that"; r 'tracewarden hunt'
echo "=== the end"; g quiet; r 'journalctl -u tw-core -u tw-sensor -u tw-act --no-pager -o cat | grep -E "WARN|ERROR" | sort | uniq -c | sort -rn | head -15'
N=$(r "tracewarden status --json | jq .alerts.written"); r reboot; sleep 15; up; desk; sleep 60; echo "alerts written after a restart: $(r "tracewarden status --json | jq .alerts.written")"; g latest; r 'tracewarden status | head -14; ls -la /home/alice/.local/share/keyrings/v1; journalctl -b --no-pager -o cat | grep -i oo7 | tail -5'
r 'dnf -y remove tracewarden tracewarden-app 2>&1 | tail -3; systemctl list-units --all "tw-*" --no-legend; ls /usr/bin/tracewarden* 2>&1; ls /var/lib/tracewarden'
echo "=== done"; sudo pkill qemu
