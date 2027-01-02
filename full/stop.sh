# stop.sh PART : as root in the machine. Harmless programs that look like something else, then stopped from their alert.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh)
seqof(){ $T status --json | jq -r --arg f "$1" '[.alerts.latest[]|select(.feature==$f)][0].seq'; }
pidof_(){ $T status --json | jq -r --argjson n "$1" '[.alerts.latest[]|select(.seq==$n)][0].process|"\(.pid) \(.program)"'; }
tree(){ local p; for p in "$@"; do [ -d /proc/$p ] || { echo "   $p is over"; continue; }; for q in $p $(pgrep -P $p) $(for c in $(pgrep -P $p); do pgrep -P $c; done); do echo "   $(ps -o pid=,user=,stat=,args= -p $q | cut -c1-90)"; done; done; }
py(){ a "mkdir -p ~/.local/bin; cp \$(readlink -f /usr/bin/python3) ~/.local/bin/$1"; }
hide(){ printf '%s\n' "$1" | base64 -w0; }
CHATTY='python3 /usr/local/lib/chatty.py & sleep 900 & (sleep 900; :) & wait'
case_far(){ ip addr add 203.0.113.7/32 dev lo; cat > /usr/local/lib/far.py <<'P'
import socket,threading
s=socket.create_server(("203.0.113.7",443),backlog=99)
def one(c):
    n=0
    try:
        while True:
            d=c.recv(65536)
            if not d: break
            n+=len(d)
    except OSError as e: print("cut:",e,flush=True)
    print("got",n,flush=True)
while 1: threading.Thread(target=one,args=(s.accept()[0],)).start()
P
printf 'import socket,time\ns=socket.create_connection(("203.0.113.7",443))\nwhile True: s.send(b"x"*1000); time.sleep(.05)\n' > /usr/local/lib/chatty.py; chmod 644 /usr/local/lib/*.py; systemd-run -q --collect --unit=far python3 /usr/local/lib/far.py; sleep 1; ss -ltn | grep 203; }
case_family(){ B=$(hide "# one
$CHATTY"); a "nohup sh -c 'echo $B | base64 -d | bash' >/dev/null 2>&1 &"; for i in $(seq 40); do [ $(count TW-EXE-025) -gt 0 ] && break; sleep .3; done; N=$(seqof TW-EXE-025); set -- $(pidof_ $N); P=$1; echo "alert $N, process $P $2"; sleep 1; tree $P; ss -Htn dst 203.0.113.7
  echo "-- stop, as alice"; a "time $T stop $N"; sleep .3; tree $P; echo "   connections left: $(ss -Htn dst 203.0.113.7 | wc -l)"; journalctl -u far -o cat --no-pager | tail -2
  echo "-- pauses"; a "$T pauses" | tail -5; echo "-- resume"; a "$T resume $P"; sleep .3; tree $P; echo "-- stop again, then for good"; a "$T stop $N"; a "$T stop $N --end"; sleep .5; tree $P; pgrep -fa 'sleep 900|chatty' ; echo "-- once more"; a "$T stop $N"; echo $?; }
case_root(){ B=$(hide "# two
$CHATTY"); a "echo correct-horse | sudo -S -v 2>/dev/null; echo $B | base64 -d | sudo -S bash" >/dev/null 2>&1 & sleep 4; N=$(seqof TW-EXE-025); set -- $(pidof_ $N); P=$1; echo "alert $N, process $P"; tree $P; echo "-- as alice"; a "$T stop $N"; echo "$?"; tree $P | head -1; echo "-- as root"; $T stop $N; sleep .3; tree $P; echo "-- alice cannot let it go on"; a "$T resume $P"; $T resume $P; $T stop $N --end; tree $P; }
case_service(){ cp $(readlink -f /usr/bin/python3) /usr/local/bin/svc3; systemd-run -q --collect --unit=toysvc /usr/local/bin/svc3 -c 'import time;time.sleep(900)' --donate-level=1; sleep 5; N=$(seqof TW-EXE-013); echo "alert $N $(pidof_ $N)"; $T stop $N; echo "$?, $(systemctl is-active toysvc)"; systemctl stop toysvc; }
case_again(){ py up3; a 'mkdir -p ~/.config/systemd/user; printf "[Service]\nExecStart=%%h/.local/bin/up3 -c \"import time;time.sleep(900)\" --donate-level=1\nRestart=always\nRestartSec=1\n" > ~/.config/systemd/user/up.service; export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user daemon-reload; systemctl --user start up'; sleep 5; N=$(seqof TW-EXE-013); set -- $(pidof_ $N); echo "alert $N, process $1 $2"; a "$T stop $N"; sleep 8; echo "eight seconds later: $(a 'XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user show -p MainPID --value up'), it was $1"; tree $1
  a "$T stop $N --end"; sleep 4; echo "ended, and four seconds later: $(a 'XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user show -p MainPID --value up')"; a 'XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user stop up'; }
case_over(){ py gone3; a '~/.local/bin/gone3 -c pass --donate-level=1'; sleep 4; N=$(seqof TW-EXE-013); echo "alert $N $(pidof_ $N)"; a "$T stop $N"; a "$T stop 999999"; a "$T stop $(seqof TW-EXE-025) "; }
case_many(){ B=$(hide "# three
for i in \$(seq 40); do sleep 700 & done; wait"); a "nohup sh -c 'echo $B | base64 -d | bash' >/dev/null 2>&1 &"; sleep 4; N=$(seqof TW-EXE-025); a "time $T stop $N"; ps -eo stat=,args= | grep '[s]leep 700' | cut -c1 | sort | uniq -c; a "$T stop $N --end"; pgrep -fc 'sleep 700'; }
case_ui(){ py ui3; a 'nohup ~/.local/bin/ui3 -c "import subprocess,time;subprocess.Popen([\"sleep\",\"950\"]);time.sleep(900)" --donate-level=1 >/dev/null 2>&1 &'; sleep 5; seqof TW-EXE-013 > /tmp/uiseq; pidof_ $(cat /tmp/uiseq) | cut -d' ' -f1 > /tmp/uipid; chmod 644 /tmp/uiseq /tmp/uipid; echo "alert $(cat /tmp/uiseq) process $(cat /tmp/uipid)"; }
case_uiroot(){ B=$(hide "# four
sleep 960 & wait"); (a "echo correct-horse | sudo -S -v 2>/dev/null; echo $B | base64 -d | sudo -S bash; sudo -K" >/dev/null 2>&1 &); sleep 5; seqof TW-EXE-025 > /tmp/uiseq; pidof_ $(cat /tmp/uiseq) | cut -d' ' -f1 > /tmp/uipid; echo "alert $(cat /tmp/uiseq) process $(cat /tmp/uipid)"; }
case_see(){ tree $(cat /tmp/uipid); }
case_tell(){ latest | grep -a RSP | head; fired; cost; denied; journalctl -u tw-act --no-pager -o cat | tail -14 | cut -c1-260; journalctl -u tw-sensor -u tw-core -u tw-act --no-pager -o cat | grep -aE "ERROR| WARN " | grep -v "engine::alerts\|asked to stop" | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head; }
case_$W
