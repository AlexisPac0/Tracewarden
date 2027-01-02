T=tracewarden; export LC_ALL=C.UTF-8
echo "before"; $T packages; echo "code $?"; time $T packages --update; echo "code $?"; ls -la ~/.local/share/tracewarden; head -2 ~/.local/share/tracewarden/malicious-packages.txt; tail -1 ~/.local/share/tracewarden/malicious-packages.txt
python3 -m venv v && v/bin/pip install -q requests 2>/dev/null; mkdir -p web && cd web && npm init -y >/dev/null && npm install --silent express; cd ..; time $T packages; echo "code $?"
mkdir -p ~/tw-test/node_modules/x && cd ~/tw-test && name=$(grep -m1 -A1 '^npm:' ~/.local/share/tracewarden/malicious-packages.txt | tail -1 | cut -d' ' -f1) && echo "{\"name\":\"$name\",\"version\":\"1.0.0\"}" > node_modules/x/package.json; $T packages ~/tw-test; echo "code $?"; rm -r ~/tw-test
