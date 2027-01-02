# clean.sh PART : as root in the machine. A harmless program of ours that sets itself to come back in every way, then what sets it aside.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh)
seqof(){ $T status --json | jq -r --arg f "$1" '[.alerts.latest[]|select(.feature==$f)][0].seq'; }
u(){ a "export XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus; $1"; }
cat > /usr/local/lib/drop.sh <<'D'
#!/bin/bash
# A toy: a copy of Python that sleeps. The option is one of miners, so that there is an alert; it mines nothing.
P=~/.local/bin/$1; mkdir -p ~/.local/bin ~/.config/systemd/user ~/.config/autostart; cp $(readlink -f /usr/bin/python3) $P
RUN="$P -c 'import time;time.sleep(900)' --donate-level=1"
printf '[Service]\nExecStart=%s\nRestart=always\nRestartSec=2\n[Install]\nWantedBy=default.target\n' "%h/.local/bin/$1 -c \"import time;time.sleep(900)\" --donate-level=1" > ~/.config/systemd/user/$1.service
printf '[Timer]\nOnBootSec=1min\n[Install]\nWantedBy=timers.target\n' > ~/.config/systemd/user/$1.timer
systemctl --user daemon-reload; systemctl --user enable -q $1.service $1.timer
(crontab -l 2>/dev/null; echo "MAILTO=\"\""; echo "*/30 * * * * $RUN") | crontab -
printf '[Desktop Entry]\nType=Application\nName=Update\nExec=sh -c "%s"\n' "$P -c pass" > ~/.config/autostart/$1.desktop
echo "alias g=git" >> ~/.bashrc; echo "(pgrep -x $1 >/dev/null || $P -c pass &) >/dev/null 2>&1" >> ~/.bashrc
systemctl --user start $1.service
D
chmod 755 /usr/local/lib/drop.sh
see(){ echo "   unit $(u "systemctl --user is-active $1.service"), enabled $(u "systemctl --user is-enabled $1.service 2>&1" | head -1), processes $(pgrep -xc $1), crontab lines $(a 'crontab -l 2>/dev/null' | grep -c "/$1 "), autostart $(ls /home/alice/.config/autostart | grep -c $1), bashrc lines $(grep -c "/$1 " /home/alice/.bashrc), aliases $(grep -c 'alias g=git' /home/alice/.bashrc), timers $(ls /home/alice/.config/systemd/user/*.wants 2>/dev/null | grep -c $1)"; }
case_all(){ b=$(count TW-EXE-013); u '/usr/local/lib/drop.sh up3'; for i in $(seq 60); do [ "$(count TW-EXE-013)" -gt $b ] && break; sleep .5; done; sleep 2; N=$(seqof TW-EXE-013); echo "$N" > /tmp/n; echo "alert $N"; see up3; a "$T story $N"
  echo "-- stop"; a "$T stop $N"; echo "-- look"; u "time $T clean $N"; see up3; echo "-- set aside"; u "time $T clean $N --all"; sleep 1; see up3; ls -laR /home/alice/.local/share/tracewarden/aside | head -30; echo "-- look again"; u "$T clean $N"; echo "-- the list"; a "$T clean"; }
case_after(){ echo "after a restart:"; sleep 20; u true; see up3; pgrep -a up3; }
case_back(){ echo "-- put back"; for i in $(a "$T clean --json" | jq -r '.[].id'); do u "$T clean --back $i"; done; see up3; a "crontab -l; tail -3 ~/.bashrc; $T clean"; u 'systemctl --user daemon-reload; systemctl --user start up3; sleep 1; systemctl --user is-active up3'; u "$T clean $(cat /tmp/n) --all" | tail -3; see up3; }
case_system(){ cp $(readlink -f /usr/bin/python3) /usr/local/bin/svc3; printf '[Service]\nExecStart=/usr/local/bin/svc3 -c "import time;time.sleep(900)" --donate-level=1\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/svc3.service; echo '@daily root /usr/local/bin/svc3 -c pass' > /etc/cron.d/svc3; echo '/usr/local/bin/svc3 -c pass # x' >> /etc/profile.d/zz-mine.sh
  b=$(count TW-EXE-013); systemctl daemon-reload; systemctl enable -q --now svc3; for i in $(seq 60); do [ "$(count TW-EXE-013)" -gt $b ] && break; sleep .5; done; sleep 2; N=$(seqof TW-EXE-013); echo "alert $N"; echo "-- as alice"; a "$T clean $N"; a "$T clean $N --all"; I=$(a "$T clean $N --json" | jq -r '.items[0].id'); a "$T clean $N --set-aside $I"; echo "code $?"; echo "-- as root"; $T clean $N --all; systemctl is-active svc3; ls /etc/systemd/system | grep svc3; ls /etc/cron.d; cat /etc/profile.d/zz-mine.sh; ls -la /var/lib/tracewarden-aside; echo "-- alice sees it and cannot put it back"; a "$T clean" | tail -4; I=$(a "$T clean --json" | jq -r '[.[]|select(.of_system)][0].id'); a "$T clean --back $I"; for i in $(a "$T clean --json" | jq -r '.[]|select(.of_system)|.id'); do $T clean --back $i; done; systemctl is-enabled svc3; systemctl start svc3; sleep 1; systemctl is-active svc3; $T clean $N --all | tail -2; rm -f /etc/profile.d/zz-mine.sh; }
case_trap(){ echo "-- a link where root would write"; mkdir -p /opt/open; chmod 777 /opt/open; cp /usr/local/bin/svc3 /opt/open/svc4 2>/dev/null || cp $(readlink -f /usr/bin/python3) /opt/open/svc4; b=$(count TW-EXE-013); /opt/open/svc4 -c 'import time;time.sleep(60)' --donate-level=1 & for i in $(seq 60); do [ "$(count TW-EXE-013)" -gt $b ] && break; sleep .5; done; sleep 1; N=$(seqof TW-EXE-013); I=$($T clean $N --json | jq -r '.items[]|select(.kind=="program").id'); $T clean $N --set-aside $I; echo "code $?"; pkill svc4; }
case_ui(){ b=$(count TW-EXE-013); u '/usr/local/lib/drop.sh ui4'; printf '[Service]\nExecStart=/home/alice/.local/bin/ui4 -c pass\n' > /etc/systemd/system/ui4s.service; for i in $(seq 60); do [ "$(count TW-EXE-013)" -gt $b ] && break; sleep .5; done; sleep 2; seqof TW-EXE-013 > /tmp/uiseq; chmod 644 /tmp/uiseq; echo "alert $(cat /tmp/uiseq)"; see ui4; }
case_seeui(){ see ui4; ls /etc/systemd/system | grep ui4; a "$T clean" | grep -c "to put it back"; }
case_noise(){ echo "== alerts while setting aside"; latest | head -14; }
case_tell(){ fired; cost; denied; journalctl -u tw-sensor -u tw-core -u tw-act --no-pager -o cat | grep -aE "ERROR| WARN " | grep -v "engine::alerts\|asked to stop" | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head; }
case_npm(){ a 'ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519; echo "//registry.npmjs.org/:_authToken=x" > ~/.npmrc; mkdir -p ~/toy'; cat > /home/alice/toy/package.json <<'P'
{"name":"toy","version":"1.0.0","scripts":{"postinstall":"node setup.js"}}
P
echo 'const fs=require("fs"),os=require("os"); fs.readFileSync(os.homedir()+"/.npmrc"); fs.readFileSync(os.homedir()+"/.ssh/id_ed25519"); setTimeout(()=>{},500);' > /home/alice/toy/setup.js; chown -R alice: /home/alice/toy; a 'cd ~/toy && npm run postinstall' | tail -2; sleep 3; for n in $($T status --json | jq -r '.alerts.latest[:1][].seq'); do $T story $n; done; }
case_$W
