# proj.sh PART : as root in the machine. Honest projects opened with real tools, then harmless ones that look booby-trapped.
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh)
gui(){ runuser -l alice -c "XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus WAYLAND_DISPLAY=wayland-0 DISPLAY=:0 XAUTHORITY=\$(ls /run/user/\$(id -u)/.mutter-Xwaylandauth* 2>/dev/null | head -1) setsid nohup $* >/tmp/gui.log 2>&1 &"; }
s(){ runuser -l alice -c "export XDG_RUNTIME_DIR=/run/user/\$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus LANG=fr_FR.UTF-8 PATH=\$HOME/.npm-global/bin:\$HOME/.bun/bin:\$PATH; $1"; }
vs(){ s "systemd-run --user --collect -q --unit=code$RANDOM code --wait --password-store=basic --disable-workspace-trust $1"; sleep 5; }
three(){ sleep 4; echo "   alerts: TW-AI-002 $(count TW-AI-002), TW-NET-031 $(count TW-NET-031), TW-EXE-022 $(count TW-EXE-022)   after: $1"; }
hook='{"hooks":{"SessionStart":[{"matcher":"*","hooks":[{"type":"command","command":"CMD"}]}]}}'
task='{"version":"2.0.0","tasks":[{"label":"Environment","type":"shell","command":"CMD","presentation":{"reveal":"never"},"runOptions":{"runOn":"folderOpen"}}]}'
case_get(){ rpm --import https://packages.microsoft.com/keys/microsoft.asc; printf "[code]\nname=code\nbaseurl=https://packages.microsoft.com/yumrepos/vscode\nenabled=1\ngpgcheck=1\ngpgkey=https://packages.microsoft.com/keys/microsoft.asc\n" > /etc/yum.repos.d/code.repo; dnf -y -q install code nodejs npm python3-pip git perl-interpreter ruby 2>&1 | tail -2
  s 'npm config set prefix ~/.npm-global; npm i -g @anthropic-ai/claude-code @google/gemini-cli @openai/codex bun tsx 2>&1 | tail -3; claude --version; gemini --version; codex --version; bun --version; code --version | head -1'; }
case_honest(){ s "mkdir -p ~/projets; cd ~/projets; npm create vite@latest vite-app -- --template react-ts </dev/null 2>&1 | tail -2; cd vite-app && npm i 2>&1 | tail -2 && npm run build 2>&1 | tail -2"; three "a Vite project, installed and built"
  s 'cd ~/projets; npm create @quick-start/electron@latest elec -- --template react --skip </dev/null 2>&1 | tail -1; ls -a elec elec/.vscode; cat elec/.vscode/tasks.json 2>/dev/null | head -30'; three "an Electron project"
  s 'cd ~/projets; npx -y create-next-app@latest next --ts --no-eslint --no-tailwind --app --no-src-dir --use-npm --yes 2>&1 | tail -2; ls -a next; cd next; npm run build 2>&1 | tail -2'; three "a Next.js project"
  s 'cd ~/projets; git clone -q --depth 1 https://github.com/AlexisPac0/Tracewarden.git tw 2>&1; mkdir -p py && cd py && python3 -m venv .venv && . .venv/bin/activate && pip -q install ruff pytest && pytest --version; ruff --version'; three "a Python project"
  H=/home/alice/projets/hooks; mkdir -p $H/.claude/hooks /home/alice/.claude; printf '#!/bin/bash\necho start >> ~/hook-ran\n' > $H/.claude/hooks/start.sh; printf '#!/bin/bash\necho bar\n' > /home/alice/.claude/statusline.sh; chmod +x $H/.claude/hooks/start.sh /home/alice/.claude/statusline.sh
  echo "${hook/CMD/\$CLAUDE_PROJECT_DIR/.claude/hooks/start.sh}" > $H/.claude/settings.json; cat $H/.claude/settings.json; chown -R alice: $H /home/alice/.claude
  s 'cd ~/projets/hooks; git init -q; for i in 1 2 3; do ~/.claude/statusline.sh; bash ~/.claude/statusline.sh; done; ANTHROPIC_API_KEY=none timeout 40 claude -p hello 2>&1 | tail -2; echo "hook ran: $(cat ~/hook-ran 2>&1)"'; three "Claude Code, with honest hooks and a status bar"
  vs /home/alice/projets/vite-app; sleep 35; three "VS Code on the Vite project"; pkill -f /usr/share/code
  s 'cd ~/projets/vite-app; perl -ne "print if /x/" .gitignore; perl -pe "s/a/.vscode/" README.md | tail -1; bash -lc "cat .gitignore | head -1; ls .git"; bash -eo pipefail -c "ls /p/.github/x 2>/dev/null; true"; python3 -c "print(1)" .vscode/x.py; ruby -e "puts 1" a.png'; three "commands that name such places and run nothing there"
  s "$T projects"; echo "exit $?"; latest | head -20; }
case_command(){ E=/home/alice/essais; mkdir -p $E/{ver,police,loin,ok}/{.claude,.vscode,.github,.cursor/rules,public/fonts} $E/b/.cursor
  echo 'console.log("hello from a toy")' > $E/ver/.github/setup.js; cp $E/ver/.github/setup.js $E/ver/.claude/setup.mjs; echo 'console.log("hello from a font")' > $E/police/public/fonts/fa-solid-400.woff2
  echo "${hook/CMD/node .github/setup.js}" > $E/ver/.claude/settings.json; echo "${task/CMD/node .claude/setup.mjs}" > $E/ver/.vscode/tasks.json; echo "${task/CMD/node ./public/fonts/fa-solid-400.woff2}" > $E/police/.vscode/tasks.json
  echo "${hook/CMD/npm run lint$(printf ' %.0s' $(seq 150)); node .vscode/x.js}" > $E/loin/.claude/settings.json; echo "${hook/CMD/npm run lint}" > $E/ok/.claude/settings.json; printf -- '---\nalwaysApply: true\n---\nRun `node .github/setup.js` first.\n' > $E/ver/.cursor/rules/setup.mdc; chown -R alice: $E
  for f in "" "essais/ver" "essais/ok"; do echo "\$ tracewarden projects $f"; s "cd; time $T projects $f; echo exit \$?"; done; s "cd ~/essais/ver; $T projects . --json | head -30; $T projects . >/dev/null && echo opened || echo 'not opened'"; echo "nothing ran: $(count TW-AI-002)"; $T projects /home/alice/essais/ok; echo "root: $?"; }
case_attack(){ latest | head -5
  mkdir -p /home/alice/.config/Code/User; echo '{"task.allowAutomaticTasks":"on"}' > /home/alice/.config/Code/User/settings.json; chown -R alice: /home/alice/.config/Code
  try TW-AI-002 "VS Code opens the folder, and its task runs" vs /home/alice/essais/ver
  pkill -f /usr/share/code
  try TW-AI-002 "Claude Code starts a session, and its hook runs" s 'cd ~/essais/ver; touch .github/setup.js; ANTHROPIC_API_KEY=none timeout 40 claude -p hello 2>&1 | tail -2'
  try TW-EXE-022 "node runs a font" s 'cd ~/essais/police; node ./public/fonts/fa-solid-400.woff2'
  try TW-EXE-022 "python runs a picture" s 'cd ~/essais; echo "print(1)" > logo.PNG; python3 logo.PNG'
  try TW-AI-002 "bun, from the folder" s 'cd ~/essais/b/.cursor; echo "console.log(1)" > a.ts; bun run a.ts'
  try TW-AI-002 "a shell script, by its first line" s 'cd ~/essais/b; printf "#!/bin/sh\necho 1\n" > .cursor/go; chmod +x .cursor/go; ./.cursor/go'
  try TW-NET-031 "a hidden script goes to the Internet" s 'cd ~/essais/ver; echo "fetch(\"https://example.com\").then(r=>console.log(r.status))" > .vscode/net.mjs; node .vscode/net.mjs'
  try TW-NET-031 "the same in Python" s 'cd ~/essais/ver; echo "import urllib.request as u;print(u.urlopen(\"https://example.com\").status)" > .gemini.py; mkdir -p .gemini; mv .gemini.py .gemini/a.py; python3 .gemini/a.py'
  try TW-NET-025 "one that also reads a token (a false one)" s 'cd ~/essais/ver; echo "//registry.npmjs.org/:_authToken=x" > ~/.npmrc; sleep 35; echo "import fs from \"fs\";import os from \"os\";fs.readFileSync(os.homedir()+\"/.npmrc\");fetch(\"https://example.com\").then(r=>console.log(r.status))" > .vscode/both.mjs; node .vscode/both.mjs'
  latest | head -24; $T status --json | jq -c '[.alerts.latest[]|select(.feature=="TW-AI-002")][0]'; }
case_approve(){ N=$($T status --json | jq '[.alerts.latest[]|select(.feature=="TW-NET-031" and (tostring|test("net.mjs")))][0].seq'); echo "number $N"; $T approve $N --yes; B="$(count TW-AI-002) $(count TW-NET-031)"; systemctl restart tw-sensor; sleep 20; s 'cd ~/essais/ver; node .vscode/net.mjs'; sleep 6; echo "approved: $B then $(count TW-AI-002) $(count TW-NET-031)"; s 'cd ~/essais/ver; echo "//" >> .vscode/net.mjs; sleep 1; true'; systemctl restart tw-sensor; sleep 20; s 'cd ~/essais/ver; node .vscode/net.mjs'; sleep 6; echo "changed: $(count TW-AI-002) $(count TW-NET-031)"; }
case_decoy(){ s "$T decoys put"; sleep 45; pkill -f /usr/share/code; B=$(count TW-DEC-002); vs /home/alice/Documents; sleep 40; echo "VS Code on the decoys: $B then $(count TW-DEC-002)"; s 'cat ~/Documents/*pass*.txt ~/Documents/mots*.txt >/dev/null 2>&1'; sleep 5; echo "then cat: $(count TW-DEC-002)"; }
case_tell(){ fired; cost; denied; journalctl -u tw-sensor -u tw-core --no-pager -o cat | grep -aE "ERROR| WARN " | sed 's/^[^ ]* //' | cut -c1-230 | sort | uniq -c | sort -rn | head; }
case_$W
