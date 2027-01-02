# leave.sh honest|thief : as root in the machine
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh)
fires(){ $T status --json | jq -r '[.rules.rules[]|select(.id=="TW-NET-024" or .id=="TW-NET-025")|"\(.id)=\(.alerts+.held_back)"]|join(" ")'; }
events(){ $T status --json | jq -c '.journal|{events,bytes}' 2>/dev/null; $T status | grep -iE "event|journal" | head -4; }
use(){ local what=$1 b=$(fires) n=$SECONDS; shift; "$@" >/tmp/o 2>&1; local code=$?; sleep 3; local now=$(fires); printf '%s  %3d s  code %d  %s%s\n' "$([ "$b" = "$now" ] && echo "quiet" || echo "ALERT")" $((SECONDS-n)) $code "$what" "$([ "$b" = "$now" ] || echo "  $now")"; }
if [ $W = honest ]; then
  a 'mkdir -p ~/.aws ~/.config/gh ~/.docker ~/.ssh ~/.config/rclone ~/Documents; printf "[default]\naws_access_key_id=AKIAFAKEFAKEFAKEFAKE\naws_secret_access_key=fake\n" > ~/.aws/credentials; printf "[default]\nregion=eu-west-3\n" > ~/.aws/config
    echo "//registry.npmjs.org/:_authToken=npm_fake" > ~/.npmrc; echo "https://alice:fake@github.com" > ~/.git-credentials; git config --global credential.helper store; echo "{\"auths\":{}}" > ~/.docker/config.json
    ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519; printf "github.com:\n    oauth_token: gho_fake\n    user: alice\n" > ~/.config/gh/hosts.yml; seq 2000 > ~/Documents/a.txt'
  sleep 45; echo "== honest use, before: $(fires)"; events
  use "Firefox, a first time" a 'timeout 60 firefox --headless --screenshot ~/x.png https://www.wikipedia.org'
  use "Firefox, on its passwords" a 'timeout 60 firefox --headless --screenshot ~/x.png https://www.mozilla.org'
  use "Firefox, five more" a 'for i in 1 2 3 4 5; do timeout 60 firefox --headless --screenshot ~/x.png https://example.com; done'
  use "git over HTTPS with its token" a 'for i in 1 2 3; do rm -rf ~/r; git clone -q --depth 1 https://github.com/psf/requests ~/r; git -C ~/r fetch -q; done'
  use "git ls-remote, 30 times" a 'for i in $(seq 30); do git ls-remote -q https://github.com/psf/requests HEAD; done'
  use "git over SSH" a 'GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=no" git ls-remote git@github.com:psf/requests HEAD'
  use "npm install, with a token" a 'mkdir -p ~/w && cd ~/w && npm init -y && npm install express'
  use "npx" a 'cd ~/w && npx --yes cowsay hello'
  use "gh" a 'gh repo view psf/requests'
  use "pip" a 'python3 -m venv ~/v && ~/v/bin/pip install -q requests httpx'
  use "cargo fetches" a 'cd ~ && cargo new -q c1; cd c1 && cargo add -q itoa && cargo build -q'
  use "podman pulls" a 'podman pull -q docker.io/library/alpine'
  use "the tool of AWS, from Fedora" a 'timeout 60 aws sts get-caller-identity'
  use "ansible, with the key of SSH" a 'cd ~ && ANSIBLE_HOST_KEY_CHECKING=False timeout 60 ansible all -i "github.com," -u git -m ping'
  use "paramiko on port 22" a 'timeout 40 python3 -c "import paramiko,os;c=paramiko.SSHClient();c.set_missing_host_key_policy(paramiko.AutoAddPolicy());c.connect(\"github.com\",username=\"git\",key_filename=os.path.expanduser(\"~/.ssh/id_ed25519\"))"'
  use "a backup on this disk" a 'export RESTIC_PASSWORD=x; restic init -q -r ~/b; restic backup -q -r ~/b ~/.mozilla ~/.config/mozilla ~/Documents'
  use "curl" a 'curl -sI https://example.com'
  use "VS Code, one minute" a 'export $(tr "\0" "\n" < /proc/$(pgrep -x gnome-shell | head -1)/environ | grep -aE "^(DBUS_|XDG_RUNTIME|WAYLAND|DISPLAY)" | xargs); systemd-run --user --quiet --collect --unit=code code ~/r; sleep 60; code --install-extension ms-python.python --force; sleep 15'
  sleep 20; echo "after: $(fires)"; events; echo "alerts:"; latest; cost; echo "refused by SELinux:"; denied
  journalctl -b -u tw-core -u tw-sensor --no-pager -o cat | grep -E "WARN|ERROR" | sort | uniq -c | head
fi
if [ $W = thief ]; then
  systemctl --user -M alice@ stop code 2>/dev/null; P=/usr/local/lib/reads.py; C=$(ls /home/alice/.mozilla/firefox/*/cookies.sqlite /home/alice/.config/mozilla/firefox/*/cookies.sqlite 2>/dev/null | head -1); echo "cookies: $C"
  try TW-NET-024 "a script reads the cookies, then goes out" a "python3 $P reads-first $C"
  try TW-NET-024 "another process, a moment later, elsewhere" a "PAGE=https://1.1.1.1/ python3 $P reads-first $C"
  b=$(count TW-NET-024); a "PAGE=https://1.1.1.1/ python3 $P reads-first $C"; sleep 4; echo "the very same again: before $b, after $(count TW-NET-024)"
  try TW-NET-024 "it goes out, then reads" a "python3 $P goes-first $C"
  try TW-NET-024 "a shell reads, and what it starts goes out" a "bash -c 'read -r x < $C; curl -s -o /dev/null https://example.com; sleep 1'"
  try TW-NET-025 "the key of SSH, as in the sheet" a 'python3 -c "import pathlib, urllib.request as u; (pathlib.Path.home() / \".ssh/id_ed25519\").read_bytes(); u.urlopen(\"https://example.com\")"'
  try TW-NET-025 "a token of npm, by a copy of node" a "cp /usr/bin/python3 ~/tool; ~/tool $P reads-first ~/.npmrc"
  echo "== nothing must be said"; b=$(fires)
  a "python3 $P reads-only $C"; a "curl -s -o /dev/null https://example.com"; a "python3 -c 'import time;f=open(\"$C\",\"rb\").read(1);import urllib.request as u;u.urlopen(\"http://10.0.2.2:8000\",timeout=3)'" 2>/dev/null; sleep 5; echo "before $b, after $(fires)"
  mkdir -p /opt/backup; cp /usr/bin/python3 /opt/backup/save; printf '[secrets]\nallow = ["/opt/backup"]\n' > /etc/tracewarden/config.toml; systemctl restart tw-core; sleep 8; b=$(fires)
  a "PYTHONHOME=/usr /opt/backup/save $P reads-first $C ~/.ssh/id_ed25519"; sleep 5; echo "allowed: before $b, after $(fires)"
  echo "alerts:"; latest | tail -14; events; cost; $T learn TW-NET-024 | head -4
  journalctl -b -u tw-core -u tw-sensor --no-pager -o cat | grep -E "WARN|ERROR" | sort | uniq -c | head
fi
