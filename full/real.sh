# real.sh PART : as root in the machine. The files that turn to noise are made here for this, and what reads a cookie sends zeros to a machine of the trial.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh); source <(sed -n '/^file()/p;/^far()/,/sleep 1; }$/p;/^steal()/p;/^list()/p' /root/theft.sh)
u(){ a "export XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus; $1"; }
modes(){ $T status --json | jq -c '{mode:.pauses.mode,theft:.pauses.theft,threats:[.pauses.threats[]|{t:.threat,w:.is_written,r:.real_since,q:.trial.quiet_days,n:.trial.would,l:.trial.last.exe}],trouble:.pauses.trouble}'; }
# Someone's script that writes noise in files of its own, then waits: stopped, it does not say "all".
noise(){ rm -rf /home/alice/tw-test; runuser -l alice -c 'cat > ~/noise.py <<P
import os,time
os.makedirs(os.path.expanduser("~/tw-test"),exist_ok=True)
for i in range(40):
    open(os.path.expanduser(f"~/tw-test/photo{i}.jpg"),"wb").write(os.urandom(5000)); time.sleep(.1)
print("all",flush=True); time.sleep(20)
P'; u "systemd-run --user --collect -q --unit=noise$RANDOM python3 /home/alice/noise.py"; sleep 7; p=$(pgrep -f noise.py | tail -1); echo "NOISE $1: $(ls /home/alice/tw-test | wc -l) of 40 files, state $(ps -o stat= -p ${p:-1})"; }
clear_(){ pkill -KILL -f noise.py; sleep 1; }
case_start(){ rpm -q tracewarden; pkaction --action-id io.github.alexispac0.tracewarden.stopping --verbose | head -3; $T stopping; modes; [ -n "$(file)" ] || { a 'timeout 60 firefox --headless --screenshot /home/alice/x.png https://www.wikipedia.org' >/dev/null 2>&1; sleep 35; }; echo "cookies: $(file)"; cp /root/fake.py /home/alice/fake.py; chown alice: /home/alice/fake.py; far 10; }
case_told(){ export XDG_RUNTIME_DIR=/run/user/$(id -u alice); noise "in a simulation"; clear_; steal plain "in a simulation"; sleep 3; $T stopping; modes; latest | head -4; }
case_choose(){ runuser -l alice -c "$T stopping on; echo code \$?"; t=$(date +%s%N); $T stopping on; echo "code $?, $(( ($(date +%s%N)-t)/1000000 )) ms"; modes; ls -la /etc/tracewarden/stopping.json; cat /etc/tracewarden/stopping.json; sleep 35; latest | head -3
  noise "for real, nothing restarted"; $T pauses | head -14; runuser -l alice -c "$T resume $p"; sleep 6; echo "after resume: $(ls /home/alice/tw-test | wc -l) files, $(ps -o stat= -p $p)"; clear_; steal plain "for real"; steal child "for real"; sleep 2; latest | head -5; }
case_attack(){ $T stopping simulate; modes; rm -rf /home/alice/tw-test; runuser -l alice -c 'sed -i "s/range(40)/range(400)/" ~/noise.py'; u "systemd-run --user --collect -q --unit=noise$RANDOM python3 /home/alice/noise.py"; sleep 6; echo "goes on: $(ls /home/alice/tw-test | wc -l) files"; $T stopping on ransomware; sleep 3; n=$(ls /home/alice/tw-test | wc -l); sleep 4; echo "turned on during it: $n then $(ls /home/alice/tw-test | wc -l) files, state $(ps -o stat= -p $(pgrep -f noise.py | tail -1))"; clear_; modes; }
case_config(){ cp /etc/tracewarden/config.toml /tmp/config 2>/dev/null; printf '[theft]\nmode = "simulate"\n' > /etc/tracewarden/config.toml; systemctl restart tw-core; sleep 5; modes; $T stopping on; echo "code $?"; $T stopping on ransomware; $T stopping; rm -f /etc/tracewarden/config.toml; [ -e /tmp/config ] && cp /tmp/config /etc/tracewarden/config.toml
  systemctl restart tw-core; sleep 5; echo '{' > /etc/tracewarden/stopping.json; sleep 3; modes; $T stopping | head -3; chmod 666 /etc/tracewarden/stopping.json; sleep 2; modes; rm /etc/tracewarden/stopping.json; sleep 2; modes; }
case_honest(){ $T stopping on >/dev/null; bash /root/guest.sh honest | tail -12; dnf -y -q install restic borgbackup 7zip ImageMagick rsync >/dev/null 2>&1
  a 'export RESTIC_PASSWORD=x; restic init -q -r /tmp/restic; restic -q -r /tmp/restic backup ~ 2>&1 | tail -2; borg init -e none /tmp/borg; borg create /tmp/borg::a ~ 2>&1 | tail -2; 7z a -px -mhe=on /tmp/a.7z ~/Pictures >/dev/null && echo 7z; tar czf /tmp/home.tgz ~ 2>/dev/null; rsync -a ~/Pictures/ ~/Pictures2/; for i in 1 2 3 4 5 6 7 8; do magick ~/Pictures/p$i.png ~/Pictures/q$i.jpg; done; gpg --batch --yes --passphrase x -c ~/docs.zip; git clone -q --depth 1 https://github.com/psf/requests r3 && echo git; curl -sI https://example.com | head -1' 2>&1 | tail -12
  sleep 8; echo "stopped among honest programs:"; list; modes; }
case_days(){ rm -f /etc/tracewarden/stopping.json; sleep 3; systemctl stop tw-core; rm -f /var/lib/tracewarden/trial.json; systemctl start tw-core; sleep 6; modes; timedatectl set-ntp false; for i in $(seq 14); do date -s '+1 day' >/dev/null; sleep 8; echo x >> /home/alice/day; runuser -l alice -c 'id >/dev/null'; sleep 5; done; modes; systemctl restart tw-core; sleep 6; modes; $T stopping | head -3; }
case_state(){ modes; ls -la /etc/tracewarden/; }
case_pk(){ $T packages; echo "code $?"; a "mkdir -p tw-pk/node_modules/x && cd tw-pk && n=\$(grep -A1 '^npm:' /srv/list.txt | tail -1 | cut -d' ' -f1) && echo \"{\\\"name\\\":\\\"\$n\\\",\\\"version\\\":\\\"1.0.0\\\"}\" > node_modules/x/package.json; cat node_modules/x/package.json; time $T packages --list /srv/list.txt; echo code \$?; $T packages ~/tw-pk --list /srv/list.txt --json | head -c 600; rm -r ~/tw-pk; $T packages --list /srv/list.txt; echo code \$?; head -100 /srv/list.txt > /tmp/cut.txt; $T packages --list /tmp/cut.txt; echo code \$?"; }
case_end(){ latest; fired; cost; journalctl -u tw-core -u tw-sensor -u tw-act --no-pager -o cat | grep -E "ERROR|WARN" | grep -v "engine::alerts" | sort | uniq -c | sort -rn | head -12; denied; }
case_$W
