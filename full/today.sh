# today.sh PART : as root in the machine. Real programs, installed as anyone does, with accounts and wallets that are made up here.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh)
gui(){ runuser -l alice -c "XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus WAYLAND_DISPLAY=wayland-0 DISPLAY=:0 XAUTHORITY=\$(ls /run/user/\$(id -u)/.mutter-Xwaylandauth* 2>/dev/null | head -1) setsid nohup $* >/tmp/gui.log 2>&1 &"; }
FP="com.discordapp.Discord dev.vencord.Vesktop org.telegram.desktop org.signal.Signal com.slack.Slack org.electrum.electrum org.bitcoincore.bitcoin-qt org.getmonero.Monero io.exodus.Exodus"
case_get(){
  flatpak remote-add --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo; for i in $FP; do flatpak install -y --noninteractive flathub $i >/tmp/fp.log 2>&1 && echo "flatpak $i" || { echo "NO $i"; tail -2 /tmp/fp.log; }; done
  V=$(rpm -E %fedora); dnf -y -q install https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-$V.noarch.rpm https://mirrors.rpmfusion.org/nonfree/fedora/rpmfusion-nonfree-release-$V.noarch.rpm 2>&1 | tail -1
  for i in electrum bitcoin-core bitcoin-core-desktop bitcoin-core-server bitcoin-core-utils monero discord telegram-desktop zstd; do dnf -y -q install $i >/tmp/d.log 2>&1 && echo "rpm $i" || echo "NO rpm $i: $(tail -1 /tmp/d.log | cut -c1-120)"; done
  curl -sSLf -o /root/cursor.rpm https://api2.cursor.sh/updates/download/golden/linux-x64-rpm/cursor/latest; dnf -y -q install /root/cursor.rpm 2>&1 | tail -1
  dnf -y -q install /root/sparrow.rpm 2>&1 | tail -1; rpm -ql $(rpm -qp /root/sparrow.rpm 2>/dev/null) | grep bin/ | head -3
  curl -sSLf -o /root/chrome.rpm https://dl.google.com/linux/direct/google-chrome-stable_current_x86_64.rpm; dnf -y -q install /root/chrome.rpm 2>&1 | tail -1
  mkdir -p /etc/opt/chrome/policies/managed; echo '{"ExtensionInstallForcelist":["nkbihfbeogaeaoehlefnkodbefgpgknn;https://clients2.google.com/service/update2/crx","nngceckbapebfimnlniiiahkandclblb;https://clients2.google.com/service/update2/crx"]}' > /etc/opt/chrome/policies/managed/x.json
  npm i -g --silent @google/gemini-cli @github/copilot 2>&1 | tail -2
  a 'curl -fsSL https://claude.ai/install.sh | bash' 2>&1 | tail -3; a 'curl -fsSL https://chatgpt.com/codex/install.sh | sh' 2>&1 | tail -3; a 'curl -fsSL https://opencode.ai/install | bash' 2>&1 | tail -2; a 'curl -fsS https://cursor.com/install | bash' 2>&1 | tail -3
  rpm -ql discord telegram-desktop steam sparrow cursor electrum bitcoin-core-desktop bitcoin-core-server monero 2>/dev/null | grep -E 'bin/|/(Discord|cursor|Sparrow|Telegram)$' | head -40; df -h / | tail -1; }
case_make(){
  a 'mkdir -p ~/.claude ~/.codex ~/.gemini ~/.copilot ~/.local/share/opencode; echo "{\"claudeAiOauth\":{\"accessToken\":\"fake\",\"refreshToken\":\"fake\",\"expiresAt\":1,\"scopes\":[\"user:inference\"]}}" > ~/.claude/.credentials.json; echo "{\"OPENAI_API_KEY\":\"fake\"}" > ~/.codex/auth.json; echo "{\"access_token\":\"fake\",\"refresh_token\":\"fake\",\"expiry_date\":1}" > ~/.gemini/oauth_creds.json; echo "{\"security\":{\"auth\":{\"selectedType\":\"oauth-personal\"}}}" > ~/.gemini/settings.json; echo "{\"anthropic\":{\"type\":\"api\",\"key\":\"fake\"}}" > ~/.local/share/opencode/auth.json; echo "{}" > ~/.copilot/config.json'
  a 'electrum create --offline 2>&1 | head -3; flatpak run org.electrum.electrum create --offline 2>&1 | head -3; flatpak run --command=bitcoin-wallet org.bitcoincore.bitcoin-qt -wallet=savings create 2>&1 | tail -2; ls -la ~/.electrum/wallets'
  a '(bitcoind -connect=0 -daemonwait; bitcoin-cli createwallet savings; sleep 2; bitcoin-cli stop) 2>&1 | tail -4; ls -R ~/.bitcoin | head -20'
  a 'mkdir -p ~/Monero/wallets/main; printf "0\n" | timeout 60 monero-wallet-cli --offline --generate-new-wallet ~/Monero/wallets/main/main --password x --mnemonic-language English --command exit 2>&1 | tail -2; ls ~/Monero/wallets/main'; }
all(){
  for i in $FP; do gui "flatpak run $i"; sleep $1; echo "$i: $(a "flatpak ps --columns=application" | grep -c $i) running, $(grep -av '^$' /tmp/gui.log | tail -1 | cut -c1-150)"; R=/home/alice/.var/app/$i; find $R -maxdepth 6 -type f \( -name 'config.json' -o -name '*.seco' -o -name 'passphrase.json' -o -name Cookies -o -name 'wallet.dat' -o -name '*.keys' -o -path '*wallets/*' -o -path '*leveldb/*.l*' \) 2>/dev/null | head -6; runuser -l alice -c "flatpak kill $i"; sleep 1; done 2>/dev/null
  for i in /usr/bin/discord /usr/bin/Discord /usr/bin/telegram-desktop /usr/bin/Telegram /usr/bin/electrum /usr/bin/bitcoin-qt "/usr/bin/cursor --no-sandbox" /opt/sparrow/bin/Sparrow /opt/sparrowwallet/bin/Sparrow; do [ -e ${i%% *} ] || continue; echo "start $i"; gui "$i"; sleep $1; a "pkill -f '^${i%% *}'; pkill -i discord; pkill -i telegram; pkill -x steam; pkill cursor; pkill Sparrow; true"; done
  gui "google-chrome-stable --no-first-run --password-store=basic about:blank"; sleep $1; a 'pkill chrome'
  a 'export PATH=~/.local/bin:~/.opencode/bin:$PATH; cd ~; timeout 25 claude -p hi </dev/null 2>&1 | head -2; timeout 20 codex login status 2>&1 | tail -1; timeout 30 gemini -p hi </dev/null 2>&1 | tail -1; timeout 20 copilot -p hi </dev/null 2>&1 | head -2; timeout 20 opencode auth list 2>&1 | tail -3; timeout 15 cursor-agent status 2>&1 | tail -2'; }
case_first(){ all 45 y; a 'find ~ \( -name key_datas -o -name local.vdf -o -name "*.seco" -o -name "*.keys" -o -name wallet.dat -o -name state.vscdb -o -name default_wallet -o -name passphrase.json -o -path "*Signal/config.json" -o -path "*Local Extension Settings/*.log" -o -path "*[dD]iscord*leveldb/*.l*" -o -path "*Slack*leveldb/*.l*" -o -path "*/Slack/*ookies" -o -name "auth.json" -o -name "*.mv.db" -o -name apps.json \) 2>/dev/null | grep -v node_modules' | sort | head -80; ls -la /home/alice/.local/share/Steam /home/alice/.steam 2>/dev/null | head -40; }
case_second(){ journalctl -u tw-sensor --no-pager -o cat | grep -aE "watching who|not watched" | tail -12; all 25 y; a 'bitcoind -connect=0 -daemonwait; bitcoin-cli loadwallet savings; sleep 1; bitcoin-cli stop' 2>&1 | tail -3; }
case_third(){ for A in Electrum Cursor; do gui "/home/alice/Applications/$A.AppImage $([ $A = Cursor ] && echo --no-sandbox)"; sleep 25; echo "== $A"; for p in $(pgrep -u alice -f "mount_|$A.AppImage"); do echo "$p of $(awk '/^PPid/{print $2}' /proc/$p/status): $(readlink /proc/$p/exe) | $(tr '\0' ' ' < /proc/$p/cmdline | cut -c1-90) | fuse: $(ls -l /proc/$p/fd 2>/dev/null | grep -c /dev/fuse)"; done | head -12
  P=$(for p in $(pgrep -u alice -f "$A.AppImage|mount_"); do ls -l /proc/$p/fd 2>/dev/null | grep -q /dev/fuse && echo $p; done | head -1); echo "server $P"; F=$(ls -l /proc/$P/fd | grep /dev/fuse | awk '{print $9}'); cat /proc/$P/fdinfo/$F; grep mount_ /proc/self/mountinfo; stat /tmp/.mount_* 2>&1 | head -4; R=$(pgrep -u alice -f "mount_" | head -1); stat -L /proc/$R/exe 2>&1 | head -4; a "pkill -f mount_; pkill -f $A.AppImage; true"; sleep 2; done; uname -r; }
case_attack(){ sleep 32
  try TW-FIL-020 "cat reads the login of Claude" a 'cat ~/.claude/.credentials.json >/dev/null'
  try TW-FIL-021 "tail reads MetaMask" a 'cd ~/.config/google-chrome/Default/"Local Extension Settings"/nkbihfbeogaeaoehlefnkodbefgpgknn && tail -c1 *.log >/dev/null'
  try TW-FIL-021 "head reads Bitcoin Core" a 'head -c1 ~/.bitcoin/wallets/savings/wallet.dat >/dev/null'
  try TW-FIL-004 "wc reads Bitwarden" a 'cd ~/.config/google-chrome/Default/"Local Extension Settings"/nngceckbapebfimnlniiiahkandclblb && wc -c *.log >/dev/null; head -c1 *.log >/dev/null'
  try TW-FIL-022 "cat reads Telegram" a 'cat ~/.local/share/TelegramDesktop/tdata/key_datas >/dev/null'
  try TW-NET-024 "python reads Discord and opens a page" a 'python3 -c "import glob,os,urllib.request as u; [open(f,\"rb\").read(1) for f in glob.glob(os.path.expanduser(\"~/.config/discord/Local Storage/leveldb/*.log\"))]; u.urlopen(\"https://example.com\")"'
  try TW-NET-025 "python reads Codex and opens a page" a 'python3.15 -c "x=1" 2>/dev/null; cp /usr/bin/python3 ~/p3; ~/p3 -c "import os,urllib.request as u; open(os.path.expanduser(\"~/.codex/auth.json\")).read(); u.urlopen(\"https://example.com\")"'
  try TW-FIL-019 "one program reads three kinds" a 'tac ~/.claude/.credentials.json ~/.bitcoin/wallets/savings/wallet.dat ~/.local/share/TelegramDesktop/tdata/key_datas >/dev/null'
  a 'flatpak run org.electrum.electrum --offline -w /home/alice/.var/app/org.electrum.electrum/.electrum/wallets/default_wallet listaddresses 2>&1 | head -3'; sleep 6; latest | head -14; }
case_tell(){ sleep 5; python3 - <<'PY'
import re,glob,json,collections
seen=collections.Counter()
for f in glob.glob('/var/lib/tracewarden/**/*',recursive=True):
    try: d=open(f,'rb').read()
    except OSError: continue
    for m in re.finditer(rb'\{"schema":"tw\.event/4"',d):
        try: e,_=json.JSONDecoder().raw_decode(d[m.start():m.start()+9000].decode('utf-8','replace'))
        except ValueError: continue
        t=e.get('target') or {}
        if e['category']=='process' and 'gemini' in json.dumps(e): seen[('process',e['actor']['exe'],t['exe'],json.dumps(t)[:300])]+=1
        if t.get('secret') and t['secret'] not in('keyboard','camera','microphone'):
            p=re.sub(r'\d{6}\.(log|ldb)',r'N.\1',t['path'])
            seen[(t['secret'],e['actor']['exe'],t.get('script') or '',p)]+=1
for k,n in sorted(seen.items()): print(n,*k,sep=' | ')
PY
  latest | head -40; cost; journalctl -u tw-sensor -u tw-core --no-pager -o cat | grep -aE "ERROR| WARN " | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head -12; }
case_$W
