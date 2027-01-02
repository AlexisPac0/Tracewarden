export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case_/,$d' /root/today.sh | sed 's/^export.*W=\$1; //')
show(){ sleep 6; latest | head -${1:-12}; }
kill_(){ a "pkill -f mount_; pkill -f AppImage; true" 2>/dev/null; sleep 2; }
case_get(){ dnf -y -q install https://mirrors.rpmfusion.org/nonfree/fedora/rpmfusion-nonfree-release-$(rpm -E %fedora).noarch.rpm https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-$(rpm -E %fedora).noarch.rpm 2>&1 | tail -1; for i in fuse-libs fuse discord steam; do dnf -y -q install $i >/tmp/d.log 2>&1 && echo "rpm $i" || tail -1 /tmp/d.log; done
  E=$(curl -s https://download.electrum.org/ | grep -oE 'href="[0-9.]+/"' | tr -dc '0-9./\n' | sort -V | tail -1); a "mkdir -p ~/Applications; mv ~/RustDesk.AppImage ~/Applications; curl -sSLf -o ~/Applications/Electrum.AppImage https://download.electrum.org/${E}electrum-${E%/}-x86_64.AppImage; curl -sSLf -o ~/Applications/Cursor.AppImage https://api2.cursor.sh/updates/download/golden/linux-x64/cursor/latest; chmod +x ~/Applications/*; ls -la ~/Applications"; }
case_electrum(){ local s0=$(systemctl show -p CPUUsageNSec --value tw-sensor); gui /home/alice/Applications/Electrum.AppImage; sleep 25; show; echo "sensor: $(( ($(systemctl show -p CPUUsageNSec --value tw-sensor)-s0)/1000000 )) ms"; kill_; }
case_cursor(){ local s0=$(systemctl show -p CPUUsageNSec --value tw-sensor); gui /home/alice/Applications/Cursor.AppImage --no-sandbox; sleep 35; pgrep -u alice -fc mount_Cursor; show; echo "sensor: $(( ($(systemctl show -p CPUUsageNSec --value tw-sensor)-s0)/1000000 )) ms"; kill_; }
case_rustdesk(){ gui /home/alice/Applications/RustDesk.AppImage; sleep 25; show; $T pauses; }
case_approve(){ $T approve --tool RustDesk <<<yes 2>&1 | tail -6; sleep 3; kill_; gui /home/alice/Applications/RustDesk.AppImage; sleep 20; show 4; for p in $(pgrep -u alice -f mount_rust); do echo "state $(ps -o stat= -p $p) $(readlink /proc/$p/exe)"; done; kill_; }
case_steam(){ local b=$(count TW-FIL-007); gui /usr/bin/steam; sleep 70; echo "FIL-007: $b then $(count TW-FIL-007)"; du -sh /home/alice/.local/share/Steam; ls /home/alice/.local/share/Steam/package | head -5; for f in $(ls /home/alice/.local/share/Steam/package/*.vz.* | head -3); do head -c 16 $f | xxd; done; show; a 'pkill steam; true'; }
case_discord(){ gui /usr/bin/discord; sleep 50; ls -d /home/alice/.config/discord/app*; show; a 'pkill -i discord; true'; }
case_node(){ dnf -y -q install nodejs 2>&1 | tail -1; readlink -f /usr/bin/node; a 'mkdir -p ~/.docker; echo {} > ~/.docker/config.json; echo "require(\"fs\").readFileSync(process.env.HOME+\"/.docker/config.json\")" > ~/look.js; cp ~/look.js ~/other.js'; sleep 34
  try TW-FIL-018 "a script of node reads the keys of Docker" a 'node ~/look.js'; sleep 4; latest | head -2
  echo "node as a whole:"; $T approve --right tokens --program $(readlink -f /usr/bin/node) --yes; echo "code $?"
  $T approve --right tokens --program $(readlink -f /usr/bin/node) --script /home/alice/look.js --yes; sleep 3; systemctl restart tw-sensor; sleep 34
  b=$(count TW-FIL-018); a 'node ~/look.js'; sleep 6; echo "approved: $b then $(count TW-FIL-018)"; try TW-FIL-018 "another script of node" a 'node ~/other.js'; }
case_end(){ fired; cost; echo "refused by SELinux:"; denied; python3 - <<'PY'
import re,glob,json,collections
seen=collections.Counter()
for f in glob.glob('/var/lib/tracewarden/**/*',recursive=True):
    try: d=open(f,'rb').read()
    except OSError: continue
    for m in re.finditer(rb'\{"schema":"tw\.event/\d"',d):
        try: e,_=json.JSONDecoder().raw_decode(d[m.start():m.start()+9000].decode('utf-8','replace'))
        except ValueError: continue
        t=e.get('target') or {}; s=json.dumps(e)
        if 'AppImage' in s or '.mount_' in s: seen[(e['category'],(e.get('actor') or {}).get('exe'),t.get('exe') or t.get('program') or t.get('path'),t.get('script'))]+=1
for k,n in sorted(seen.items(),key=str)[:60]: print(n,*k,sep=' | ')
PY
}
case_$W
