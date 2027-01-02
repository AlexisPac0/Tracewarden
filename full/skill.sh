# skill.sh PART : as root in the machine. Toy skills that only say hello.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh); S=/home/alice/.claude/skills; M="python3 /usr/local/lib/skill-make.py"
seqof(){ $T status --json | jq -r --arg f "$1" '[.alerts.latest[]|select(.feature==$f)][0].seq'; }
all(){ echo $(( $(count TW-AI-004)+$(count TW-AI-005)+$(count TW-AI-006) )); }
no(){ b=$(all); a "$2" >/tmp/o 2>&1; sleep ${3:-22}; [ "$(all)" = "$b" ] && echo "OK    silent: $1" || { echo "FALSE $1"; latest | grep TW-AI | head -4; }; }
case_before(){ a "$M packages $S/was-there; $M plain $S/plain; git clone -q --depth 1 https://github.com/anthropics/skills ~/.claude/skills/official; find $S -name SKILL.md | wc -l"; }
case_start(){ sleep 30; echo "told of those that were there: $(count TW-AI-004) high (1 expected), $(count TW-AI-006) medium"; latest | grep TW-AI; }
case_arrive(){ for k in hidden packages unseen fetched; do try TW-AI-004 "$k" a "$M $k $S/$k-1"; done; try TW-AI-006 "a program" a "$M program $S/program-1 /usr/bin/true"; try TW-AI-006 "at once" a "$M once $S/once-1"; try TW-AI-004 "in a project" a "$M hidden ~/dev/shop/.agents/skills/deploy"; latest | grep TW-AI
 no "an honest one" "$M plain $S/plain-2"; no "the same once more" "$M hidden $S/hidden-1"; no "in a cache" "$M hidden ~/.cache/x/y"; no "in /tmp" "$M hidden /tmp/z"
 no "two hundred official ones" 'for i in $(seq 10); do cp -r ~/.claude/skills/official ~/.claude/skills/official-$i; done' 60; no "installed by the tool of skills.sh" 'cd ~ && npx -y skills add vercel-labs/agent-skills --all -g -y' 30; tail -3 /tmp/o; no "npm in a skill" 'cd ~/.claude/skills/plain-2 && npm init -y >/dev/null && npm install --silent is-odd && touch SKILL.md'; }
case_run(){ try TW-AI-005 "its script runs" a "cd /tmp && setsid -f node $S/hidden-1/scripts/hello.mjs >/dev/null 2>&1"; N=$(seqof TW-AI-005); latest | grep TW-AI-005 | head -1; $T story $N; pgrep -af hello.mjs; $T stop $N; sleep 1; pgrep -af hello.mjs || echo "stopped"
 no "it runs again" "cd /tmp && timeout 3 node $S/hidden-1/scripts/hello.mjs" 5
 no "a folder that is moved" "$M packages /tmp/moved; mkdir -p ~/m; $M packages ~/.cache/moved; mv ~/.cache/moved $S/moved" 20; try TW-AI-005 "the one that was moved runs" a "cd $S/moved && (timeout 30 node scripts/hello.mjs &) ; sleep 1"; latest | grep TW-AI-005 | head -1; no "an honest one runs" "node $S/plain/scripts/hello.mjs; bash -c 'cd $S/plain && node scripts/hello.mjs'" 5; }
case_restart(){ b=$(all); systemctl restart tw-core tw-sensor; sleep 45; echo "after a restart: $(( $(all) - 0 )) told (0 expected)"; latest | grep TW-AI | head -3; cat /var/lib/tracewarden/skills.json | head -c 600; echo; }
case_tell(){ a "tracewarden projects" | tail -40; latest | head -30; fired; cost; denied; journalctl -u tw-sensor -u tw-core -u tw-act --no-pager -o cat | grep -aE "ERROR| WARN " | grep -v "engine::alerts\|asked to stop" | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head; }
case_$W
