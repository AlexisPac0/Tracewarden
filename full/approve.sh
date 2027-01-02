# approve.sh PART : as root in the machine. The scripts open a keyboard and sleep: they read nothing.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh); R=TW-PHY-015; L=/etc/tracewarden/approvals.json
kbd=$(ls /dev/input/by-path/*-kbd | head -n 1)
use(){ local rule=$1 what=$2 b; shift 2; systemctl restart tw-sensor; sleep 5; b=$(count $rule); "$@" >/tmp/o 2>&1; sleep 3; local n=$(count $rule); printf '%s  %s  %s\n' "$([ "$b" = "$n" ] && echo quiet || echo "ALERT $b $n")" "$rule" "$what"; }
asked(){ $T status --json | jq -c '[.alerts.latest[]|select(.asked)][0]|{seq,feature,asked}'; }
seq_of(){ $T status --json | jq -r --arg r $1 '[.alerts.latest[]|select(.feature==$r)][0].seq'; }
hear(){ runuser -l alice -c "timeout 4 python3 $1 $kbd"; }
again(){ sleep 1; cat $L 2>/dev/null | jq -c '.approvals[]|{right,p:.program.path,ps:(.program.sha256//"-")[0:8],s:.script.path,ss:(.script.sha256//"-")[0:8]}'; }
case_start(){ rpm -q tracewarden tracewarden-app polkit gnome-shell; ls -l /usr/share/polkit-1/actions/*tracewarden*; pkaction --action-id io.github.alexispac0.tracewarden.approve --verbose; usermod -aG input alice
  cat > /home/alice/keys.py <<P
import sys, time
f = open(sys.argv[1], "rb", 0)
time.sleep(3)
P
  sed 's/^import/# another one\nimport/' /home/alice/keys.py > /home/alice/other.py; chown alice: /home/alice/*.py
  $T approve; $T status | grep approved; }
case_first(){ try $R "alice's script listens" hear keys.py; asked; }
case_after(){ echo "the list:"; again; ls -l $L; $T approve; $T status | grep approved; sleep 2; use $R "the same script again" hear keys.py; use $R "by its whole path, from elsewhere" runuser -l alice -c "cd /tmp && timeout 4 python3 /home/alice/keys.py $kbd"
  use $R "another script" hear other.py; echo '# changed' >> /home/alice/keys.py; sleep 1; use $R "the approved one, changed" hear keys.py; asked
  sed -i '$d' /home/alice/keys.py; use $R "as it was" hear keys.py
  cp $(readlink -f /usr/bin/python3) /tmp/python3.14; use $R "the same script, by a Python that is not the system's" runuser -l alice -c "/tmp/python3.14 /home/alice/keys.py $kbd"
  cp /home/alice/keys.py /tmp/k.py; runuser -l alice -c "mv ~/keys.py ~/keys.bak; ln -s ~/keys.bak ~/keys.py"; use $R "a link to it, with the same content" hear keys.py; runuser -l alice -c "rm ~/keys.py; mv ~/keys.bak ~/keys.py"
  runuser -l alice -c "echo x > ~/.npmrc"; echo 'print(len(open("/home/alice/.npmrc").read()))' > /home/alice/keys2.py; cat /home/alice/keys2.py >> /home/alice/keys.py; $T approve --right input --program $(readlink -f /usr/bin/python3) --script /home/alice/keys.py --yes; use TW-FIL-016 "approved for the keyboard, it reads a token" hear keys.py; asked; }
case_cli(){ echo "- a program of alice"; cp /usr/bin/sleep /home/alice/mine; chown alice: /home/alice/mine; m(){ runuser -l alice -c "exec ~/mine 3 < $kbd"; }; try $R "her program listens" m; s=$(seq_of $R); asked
  echo "without rights:"; runuser -l alice -c "$T approve $s --yes; echo code \$?"; runuser -l alice -c "$T approve $s </dev/null; echo code \$?"
  $T approve $s --yes; use $R "her program again" m; $T approve $s --yes | tail -1; again; id=$(jq -r '.approvals[-1].id' $L); $T approve --remove $id; sleep 2; use $R "taken back" m
  echo "- from /tmp"; cp /usr/bin/true /tmp/tool; try TW-EXE-005 "a program of /tmp" runuser -l alice -c /tmp/tool; asked; s=$(seq_of TW-EXE-005); $T approve $s --yes; sleep 2; use TW-EXE-005 "again" runuser -l alice -c /tmp/tool; cp /usr/bin/id /tmp/tool; use TW-EXE-005 "another one in its place" runuser -l alice -c /tmp/tool
  echo "- what is refused"; mkdir -p /home/alice/.ssh; echo x > /home/alice/.ssh/id_ed25519; chown -R alice: /home/alice/.ssh; sleep 40; try TW-FIL-014 "cat reads a key" runuser -l alice -c 'cat ~/.ssh/id_ed25519'; asked; $T approve $(seq_of TW-FIL-014) --yes; echo "code $?"
  echo 'print(len(open("/home/alice/.ssh/id_ed25519").read()))' > /home/alice/k.py; try TW-FIL-014 "a script reads a key" runuser -l alice -c 'python3 ~/k.py'; asked; $T approve $(seq_of TW-FIL-014) --yes; echo "code $?"
  $T approve 999999 --yes; $T approve --right input --program /usr/bin/python3.14 --yes; $T approve --right input --program /nowhere/x --yes
  echo "- a list that others can write"; $T approve --right input --program $(readlink -f /usr/bin/python3) --script /home/alice/other.py --yes; use $R "approved" hear other.py; chmod 666 $L; sleep 3; $T status | grep approved; $T approve | head -3; use $R "the script, then" hear other.py; chmod 644 $L; sleep 3; use $R "and once it is right again" hear other.py; $T status | grep approved; }
case_end(){ latest | head -24; fired; cost; echo "refused by SELinux:"; denied; journalctl -b -u tw-core -u tw-sensor --no-pager -o cat | grep -aE "WARN|ERROR|approved" | sort | uniq -c | head -20; journalctl -b --no-pager -o cat _COMM=pkexec | tail -8; }
case_$W
