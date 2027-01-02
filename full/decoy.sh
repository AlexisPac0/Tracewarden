# decoy.sh PART : as root in the machine. Decoys, real programs around them, then programs that search.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh)
gui(){ runuser -l alice -c "XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus WAYLAND_DISPLAY=wayland-0 DISPLAY=:0 XAUTHORITY=\$(ls /run/user/\$(id -u)/.mutter-Xwaylandauth* 2>/dev/null | head -1) setsid nohup $* >/tmp/gui.log 2>&1 &"; }
s(){ runuser -l alice -c "export XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus LANG=fr_FR.UTF-8; $1"; }
who(){ sleep 3; python3 - "$1" <<'PY'
import re,glob,json,collections,sys,os
seen=collections.Counter(); last='/tmp/seen.json'; old=set(json.load(open(last))) if os.path.exists(last) else set(); ids=set()
for f in glob.glob('/var/lib/tracewarden/**/*',recursive=True):
    try: d=open(f,'rb').read()
    except OSError: continue
    for m in re.finditer(rb'\{"schema":"tw\.event/4"',d):
        try: e,_=json.JSONDecoder().raw_decode(d[m.start():m.start()+9000].decode('utf-8','replace'))
        except ValueError: continue
        t=e.get('target') or {}
        if t.get('secret')=='decoy':
            ids.add(e['id'])
            if e['id'] not in old: seen[(e['actor']['exe'],t.get('script') or '',t['path'])]+=1
json.dump(sorted(ids),open(last,'w'))
print('--',sys.argv[1],'' if seen else ': nobody opened one')
for k,n in sorted(seen.items()): print('    ',n,*k,sep=' | ')
PY
}
case_get(){ dnf -y -q install kf6-baloo-file kf6-baloo dolphin clamav syncthing nextcloud-client deja-dup restic borgbackup git ripgrep libreoffice-calc 2>&1 | tail -3; dnf -y -q install https://packages.microsoft.com/yumrepos/vscode/config.repo >/dev/null 2>&1; rpm --import https://packages.microsoft.com/keys/microsoft.asc; printf "[code]\nname=code\nbaseurl=https://packages.microsoft.com/yumrepos/vscode\nenabled=1\ngpgcheck=1\ngpgkey=https://packages.microsoft.com/keys/microsoft.asc\n" > /etc/yum.repos.d/code.repo; dnf -y -q install code 2>&1 | tail -1
  rpm -ql kf6-baloo-file kf6-baloo clamav clamd syncthing nextcloud-client localsearch tinysparql deja-dup restic borgbackup 2>/dev/null | grep -E 'bin/|libexec/' ; ps -eo user,args | grep -E 'localsearch|tracker' | grep -v grep; }
case_put(){ ls -la /home/alice; cat /home/alice/.config/user-dirs.dirs | grep -v '^#'; s "$T decoys; $T decoys put; $T decoys; $T decoys --json | head -4; ls -la ~/Documents ~/Downloads"; sudo -u alice sudo -n true 2>/dev/null; SUDO_USER=alice $T decoys put; echo "gmail: hunter2" > /home/alice/passwords.txt; chown alice: /home/alice/passwords.txt; sleep 40; journalctl -u tw-sensor --no-pager -o cat | grep -aE "watching who|not watched" | tail -3; who "just put"; }
case_files(){ s 'gsettings list-recursively org.freedesktop.Tracker3.Miner.Files 2>/dev/null | head -12; localsearch status 2>&1 | tail -5; localsearch search passe 2>&1 | head -5'
  sleep 2; for f in /home/alice/Documents/*.txt; do touch "$f"; done; who "touch, by root"; sleep 45; journalctl -b --no-pager -o cat _UID=$(id -u alice) | grep -i localsearch | tail -4; who "the search of GNOME, after a change"
  s 'for f in ~/Documents/*.txt ~/Downloads/*.csv; do localsearch extract "$f" 2>&1 | grep -c plainTextContent; done; localsearch reset --filesystem 2>&1 | tail -1; systemctl --user restart localsearch-3.service; sleep 45; localsearch status | tail -4; localsearch search banque; localsearch info ~/Documents/mots*.txt -c 2>&1 | grep -c banque'; ps -eo args | grep -i localsearch | grep -v grep; who "the search of GNOME, from the start"
  gui "nautilus --new-window /home/alice/Documents"; sleep 14; who "Files, in the documents"; gui "nautilus --new-window /home/alice/Downloads"; sleep 10; who "Files, in the downloads"; }
case_others(){ pkill nautilus; gui "dolphin /home/alice/Documents"; sleep 15; who "Dolphin"; pkill dolphin
  s 'balooctl6 enable; balooctl6 status' 2>&1 | tail -4; gui "/usr/libexec/kf6/baloo_file"; sleep 30; s 'balooctl6 status; baloosearch6 passe' 2>&1 | tail -6; who "the search of KDE"; s 'balooctl6 disable' >/dev/null 2>&1; pkill baloo
  echo 'x:0:*:deadbeefdeadbeefdeadbeef' > /tmp/x.ndb; s 'clamscan -d /tmp/x.ndb -r ~/Documents 2>&1 | tail -8 | head -3'; who "ClamAV"
  s 'syncthing generate >/dev/null 2>&1; nohup syncthing serve --no-browser >/tmp/st.log 2>&1 & sleep 8; syncthing cli config folders add --id docs --label docs --path ~/Documents; sleep 15; tail -3 /tmp/st.log; pkill syncthing'; who "Syncthing"
  gui "code --no-sandbox --disable-workspace-trust /home/alice/Documents"; sleep 30; who "VS Code, the folder open"
  s 'cp -a ~/Documents/note* /tmp 2>/dev/null; ls -la ~/Documents >/dev/null; stat ~/Documents/* >/dev/null; file --version >/dev/null; find ~ -name "*pass*" >/dev/null; du -s ~/Documents'; who "ls, stat, find, du"
  echo "alerts so far:"; latest; }
case_attack(){ D=$(s 'ls ~/Documents/mots*'); echo "$D"
  try TW-DEC-002 "cat opens one" s 'cat ~/Documents/mots*.txt >/dev/null'
  try TW-DEC-002 "grep goes through the documents" s 'grep -r hunter2 ~/Documents'
  try TW-DEC-002 "rg goes through the home" s 'rg -q hunter3 ~'
  try TW-DEC-002 "a script of Python" s 'echo "import glob,os;[open(f).read() for f in glob.glob(os.path.expanduser(\"~/*/*.txt\"))]" > ~/look.py; python3 ~/look.py'
  try TW-DEC-002 "another script of Python" s 'cp ~/look.py ~/look2.py; python3 ~/look2.py'
  try TW-NET-030 "a program that searches, then goes out" s 'cp /usr/bin/python3 ~/p3; ~/p3 -c "import glob,os,urllib.request as u;[open(f).read() for f in glob.glob(os.path.expanduser(\"~/*/*.txt\"))];u.urlopen(\"https://example.com\")"'
  try TW-NET-030 "grep, then curl, by one shell" s 'bash -c "x=\$(<~/Documents/mots\ de\ passe.txt); curl -s https://example.com >/dev/null; :"'
  try TW-FIL-019 "a decoy among other secrets" s 'mkdir -p ~/.bitcoin; echo x > ~/.npmrc; echo x > ~/.bitcoin/wallet.dat; sleep 35; tac ~/.npmrc ~/.bitcoin/wallet.dat ~/Documents/mots*.txt >/dev/null'
  try TW-DEC-002 "restic saves the documents" s 'export RESTIC_PASSWORD=x; restic init -q -r /tmp/r; restic -q -r /tmp/r backup ~/Documents'
  try TW-DEC-002 "borg saves the documents" s 'borg init -e none /tmp/b; borg create /tmp/b::a ~/Documents'
  gui "gnome-text-editor /home/alice/Downloads/rootkey.csv"; sleep 8; pkill gnome-text; who "all that"; latest | head -20; $T status --json | jq -c '[.alerts.latest[]|select(.feature=="TW-DEC-002")][0]'; $T pauses; }
case_approve(){ N=$($T status --json | jq '[.alerts.latest[]|select(.feature=="TW-DEC-002" and (tostring|test("borg")))][0].seq'); echo "borg is $N"; $T approve $N --yes; $T approve; B=$(count TW-DEC-002); s 'borg create /tmp/b::b ~/Documents'; systemctl restart tw-sensor; sleep 20; s 'borg create /tmp/b::c ~/Documents'; sleep 5; echo "after: $B then $(count TW-DEC-002)"
  N=$($T status --json | jq '[.alerts.latest[]|select(.feature=="TW-DEC-002" and (tostring|test("usr/bin/grep")))][0].seq'); $T approve $N --yes; s 'cat ~/passwords.txt >/dev/null'; who "a file of the owner"; s "$T decoys"; who "our own command"; }
case_tell(){ latest | head -30; fired; cost; denied; journalctl -u tw-sensor -u tw-core --no-pager -o cat | grep -aE "ERROR| WARN " | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head; }
case_end(){ s "$T decoys remove; $T decoys; cat ~/passwords.txt; ls ~/Documents"; sleep 32; journalctl -u tw-sensor --no-pager -o cat | grep -a "watching who opens" | tail -2; }
case_$W
