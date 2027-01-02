# theft.sh PART : as root in the machine
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh); C=/etc/tracewarden/config.toml
file(){ find /home/alice/.mozilla /home/alice/.config/mozilla -name cookies.sqlite 2>/dev/null | head -1; }
mode(){ printf '[theft]\nmode = "%s"\n' $1 > $C; systemctl restart tw-core; sleep 4; }
far(){ ip netns del far 2>/dev/null; ip link del vfar 2>/dev/null; ip netns add far; ip link add vfar type veth peer name v0 netns far; nmcli dev set vfar managed no 2>/dev/null; ip addr add 203.0.113.1/24 dev vfar; ip link set vfar up; ip -n far addr add 203.0.113.7/24 dev v0; ip -n far link set v0 up; ip -n far link set lo up
  modprobe sch_netem; ip netns exec far tc qdisc add dev v0 root netem delay ${1}ms; pkill -f far.py; ip netns exec far python3 /root/far.py 443 > /tmp/far.log 2>&1 & sleep 1; }
steal(){ local n=$(wc -l < /tmp/far.log) what=$2; runuser -l alice -c "timeout ${3:-4} python3 ~/fake.py $1 '$(file)'" > /tmp/o 2>&1; sleep .5; echo "THEFT $1 $what | $(grep fake: /tmp/o || echo 'stopped') | $(tail -n +$((n+1)) /tmp/far.log | tr '\n' ';')"; pkill -KILL -f fake.py; sleep .5; }
list(){ $T status --json | jq -r '.pauses.latest[]|"  \(.role) \(.exe) \(.outcome) closed \(.closed)"' | sort | uniq -c; }
net(){ timeout 5 curl -s -o /dev/null -m 4 -w "%{http_code}" https://example.com; echo -n " "; timeout 3 bash -c 'echo > /dev/tcp/127.0.0.1/7777' 2>/dev/null && echo "loopback ok" || echo "loopback no"; }
case_start(){ rpm -q tracewarden tracewarden-app nftables; systemctl show tw-act -p CapabilityBoundingSet -p RestrictAddressFamilies -p PrivateNetwork; $T status | grep -E "pauses|network"; pkaction --action-id io.github.alexispac0.tracewarden.internet --verbose | head -4
  [ -n "$(file)" ] || { a 'timeout 60 firefox --headless --screenshot /home/alice/x.png https://www.wikipedia.org' >/dev/null 2>&1; sleep 35; }; echo "cookies: $(file)"; cp /root/fake.py /home/alice/fake.py; chown alice: /home/alice/fake.py; far 10; }
case_simulated(){ steal plain "in a simulation"; sleep 2; $T pauses; latest | head -4; }
case_real(){ mode pause; $T status | grep pauses; for w in plain child connected; do steal $w "10 ms away"; done; for i in 1 2 3 4 5 6 7 8 9; do steal plain "again $i"; done; steal read "reads only, and is let alone"; sleep 2; list; latest | head -5; far 0; steal plain "on the same network"; far 10; }
case_honest(){ mode pause; a 'timeout 60 firefox --headless --screenshot /home/alice/y.png https://www.wikipedia.org' >/dev/null 2>&1; ls -la /home/alice/y.png; a 'timeout 60 firefox --headless --screenshot /home/alice/y.png https://example.com' >/dev/null 2>&1
  a 'git clone -q --depth 1 https://github.com/psf/requests r2; python3 -m venv v2 && v2/bin/pip install -q requests; tar czf /tmp/home.tgz ~/.mozilla ~/.config 2>/dev/null; ls -la /tmp/home.tgz; curl -sI https://example.com | head -1'; sleep 5; echo "stopped among honest programs:"; list; }
case_loop(){ mode pause; runuser -l alice -c "setsid nohup python3 ~/fake.py loop '$(file)' >/dev/null 2>&1 &"; sleep 4; $T pauses | tail -5; }
case_resume(){ local p=$(pgrep -f "fake.py loop" | head -1); echo "paused: $(ps -o stat= -p $p)"; runuser -l alice -c "$T resume $p; echo code \$?; $T resume 1; echo code \$?"; sleep 4; echo "after: $(ps -o stat= -p $p); $(tail -1 /tmp/far.log)"; pkill -KILL -f "fake.py loop"; }
case_cut(){ python3 -m http.server 7777 --bind 127.0.0.1 >/dev/null 2>&1 & sleep 1; echo "before: $(net)"
  runuser -l alice -c "$T internet; $T internet off; echo code \$?"
  cat > /tmp/cut.sh <<'P'
exec > /tmp/cut.log 2>&1; T=tracewarden
net(){ timeout 5 curl -s -o /dev/null -m 4 -w "%{http_code}" https://example.com; echo -n " "; timeout 3 bash -c 'echo > /dev/tcp/127.0.0.1/7777' 2>/dev/null && echo "loopback ok" || echo "loopback no"; }
python3 - <<'Y' &
import socket,time
s=socket.create_connection(("203.0.113.7",443)); s.sendall(b"\0"*300); s.recv(1); print("held: open",flush=True); t=time.monotonic()
while True:
    try: s.sendall(b"\0"*100)
    except OSError as e: print("held: ended by", type(e).__name__, flush=True); break
    time.sleep(.05)
Y
sleep 2; t=$(date +%s%N); runuser -u alice -- $T internet off --yes; echo "code $?, $(( ($(date +%s%N)-t)/1000000 )) ms"; sleep 1; echo "cut: $(net)"; ping -c1 -W2 10.0.2.2 | tail -2 | head -1; getent hosts example.org || echo "no names"
$T internet; $T status | grep network; nft list table inet tracewarden_cut | wc -l; runuser -u alice -- $T internet on; echo "alice: code $?"
systemctl stop tw-core tw-sensor tw-act; echo "without any of ours: $(net)"; $T internet on; echo "code $?; $(net)"; systemctl start tw-core tw-act tw-sensor; sleep 4
runuser -u alice -- $T internet off --yes; sleep 1; firewall-cmd --reload; systemctl restart tw-act tw-core; sleep 4; echo "after a restart of ours and of the firewall: $(net)"; $T internet; $T internet on; sleep 3; $T internet; echo "end: $(net)"
P
  systemd-run --collect -q --unit=cut bash /tmp/cut.sh; sleep 55; cat /tmp/cut.log; latest | head -5; pkill -f "http.server 7777"; }
case_ui(){ # clicks while nobody can come in
  cat > /tmp/ui.sh <<'P'
exec > /tmp/ui.log 2>&1
u(){ runuser -l alice -c "XDG_RUNTIME_DIR=/run/user/$(id -u alice) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u alice)/bus python3 /usr/local/lib/ui.py $1 '$2'"; }
u click "Couper Internet"; sleep 1; u click "Couper maintenant"; sleep 4; echo "$(date +%T) $(tracewarden internet)"; u text | grep -i "internet" | head -8
u click "Remettre Internet"; sleep 24; echo "$(date +%T) $(tracewarden internet)"; u text | grep -i "chang\|mot de passe" | head -3
u click "Remettre Internet"; sleep 24; echo "$(date +%T) $(tracewarden internet)"; tracewarden internet on
P
  systemd-run --collect -q --unit=ui bash /tmp/ui.sh; }
case_uilog(){ cat /tmp/ui.log; latest | head -6; }
case_reboot(){ systemd-run --collect -q --unit=rb bash -c 'tracewarden internet off --yes; sleep 2; tracewarden internet > /root/before-reboot; systemctl reboot'; }
case_end(){ cat /root/before-reboot; echo "after the reboot: $(tracewarden internet) $(timeout 5 curl -s -o /dev/null -m 4 -w '%{http_code}' https://example.com)"; fired; cost; echo "refused by SELinux:"; denied; journalctl -b -1 -u tw-core -u tw-act -u tw-sensor --no-pager -o cat | grep -aE "ERROR" | sed 's/^[^ ]* //' | sort | uniq -c | head; dnf -y remove tracewarden >/dev/null 2>&1; nft list tables | grep -c tracewarden; }
case_$W
