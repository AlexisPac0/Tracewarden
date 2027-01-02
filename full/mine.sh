# mine.sh PART : as root in the machine. Honest programs that take the processor, then harmless ones that look like a miner. Nothing mines.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh)
two(){ echo "   alerts: TW-EXE-013 $(count TW-EXE-013), TW-EXE-023 $(count TW-EXE-023)   after: $1"; }
case_far(){ ip addr add 203.0.113.7/32 dev lo; systemd-run -q --collect --unit=far python3 -c 'import socket
s=socket.create_server(("203.0.113.7",443),backlog=99)
k=[]
while 1: k.append(s.accept())'; install -m644 /root/spin.py /usr/local/lib/spin.py; dnf -y -q install gcc-c++ xz java-latest-openjdk-headless blender >/dev/null 2>&1; sleep 2; ss -ltn | grep 203; }
case_honest(){ a 'grep -r "stratum+tcp://pool.example" /etc 2>/dev/null; echo "stratum+tcp://pool.example" > ~/notes.txt; cat ~/notes.txt; python3 -c "print(1)" xmrig'; two "commands that only name such words"
  # Four at once, for eleven minutes: a compiler, a compression, Java with 2 GiB, and the same shape without code.
  a 'timeout 660 openssl speed -seconds 700 -evp aes-256-gcm >/dev/null 2>&1 &'
  a 'mkdir -p ~/j; printf "public class J{public static void main(String[] a)throws Exception{var s=new java.net.Socket(\"203.0.113.7\",443);long e=System.currentTimeMillis()+240000;while(System.currentTimeMillis()<e);}}" > ~/j/J.java; cd ~/j; nohup java -Xmx2080m -Xms2080m -XX:+AlwaysPreTouch J.java >/tmp/j.log 2>&1 &'
  a 'nohup python3 /usr/local/lib/spin.py 2100 none 240 203.0.113.7 443 >/tmp/s1.log 2>&1 &'
  a 'nohup python3 /usr/local/lib/spin.py 0 code 240 203.0.113.7 443 >/tmp/s2.log 2>&1 &'
  sleep 250; two "Java, 2100 MB without code, code without memory"; cat /tmp/j.log /tmp/s1.log /tmp/s2.log; cost; }
case_attack(){ try TW-EXE-013 "an option of miners" a 'python3 -c pass --donate-level=1'
  try TW-EXE-013 "the address of a pool" a 'cp /usr/bin/true ~/.cache/upd; ~/.cache/upd -o stratum+tcp://pool.example:3333 -u x'
  try TW-EXE-013 "the name of one, that is only /usr/bin/true" a 'mkdir -p ~/m; cp /usr/bin/true ~/m/xmrig; ~/m/xmrig'
  try TW-EXE-013 "a program of the system" bash -c 'cp /usr/bin/true /var/tmp/kdevtmpfsi; /var/tmp/kdevtmpfsi'
  a 'mkdir -p ~/.local/bin; cp $(readlink -f /usr/bin/python3) ~/.local/bin/dbus-helper; nohup ~/.local/bin/dbus-helper /usr/local/lib/spin.py 2100 code 420 203.0.113.7 443 >/tmp/s3.log 2>&1 &'
  a 'mkdir -p ~/.cache/fontconfig; cp $(readlink -f /usr/bin/python3) ~/.cache/fontconfig/update; nohup ~/.cache/fontconfig/update /usr/local/lib/spin.py 0 none 780 203.0.113.7 443 >/tmp/s4.log 2>&1 &'
  B=$(count TW-EXE-013); t=$(date +%s); for i in $(seq 80); do [ $(count TW-EXE-013) -gt $B ] && break; sleep 5; done; echo "the memory: $B then $(count TW-EXE-013) after $(( $(date +%s)-t )) s"
  for i in $(seq 90); do [ $(count TW-EXE-023) -gt 0 ] && break; sleep 8; done; echo "busy from a cache: $(count TW-EXE-023) after $(( $(date +%s)-t )) s"; cat /tmp/s3.log /tmp/s4.log; latest | head -14; $T status --json | jq -c '[.alerts.latest[]|select(.feature=="TW-EXE-013")][0]'; }
case_normal(){ N=$($T status --json | jq '[.alerts.latest[]|select(.feature=="TW-EXE-013" and (tostring|test("dbus-helper")))][0].seq'); echo "number $N"; $T approve $N --yes; $T approve | head; systemctl restart tw-sensor; sleep 15; B=$(count TW-EXE-013)
  a '~/.local/bin/dbus-helper -c pass --donate-level=1'; sleep 6; echo "approved: $B then $(count TW-EXE-013)"; $T hunt 2>/dev/null | grep -A4 -i mines | head; }
case_tell(){ fired; cost; denied; journalctl -u tw-sensor -u tw-core --no-pager -o cat | grep -aE "ERROR| WARN " | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head; find /var/lib/tracewarden -name '*.jsonl*' | head -3; grep -ah '"scan.work"' $(find /var/lib/tracewarden -name '*.jsonl*') | jq -rc '[.action,.target.exe,.target.work,.actor.exe]' | sort | uniq -c; }
case_$W
