export LC_ALL=C.UTF-8; T=tracewarden; source <(sed '/^case /,$d' /root/guest.sh); D=/home/alice
seq_of(){ $T watch --help >/dev/null; $T status --json | jq -r --arg r "$1" '[.alerts.latest[]|select(.feature==$r)][0].sequence // [.alerts.latest[]|select(.feature==$r)][0].seq'; }
runuser -l alice -c 'mkdir -p ~/.bitcoin ~/.local/share/TelegramDesktop/tdata ~/.config/google-chrome/Default ~/.claude ~/.config/google-chrome/Default/"Local Extension Settings"/nkbihfbeogaeaoehlefnkodbefgpgknn; echo x > ~/.bitcoin/wallet.dat; echo x > ~/.local/share/TelegramDesktop/tdata/key_datas; echo x > ~/.config/google-chrome/Default/"Login Data"; echo x > ~/.claude/.credentials.json; echo x > ~/.config/google-chrome/Default/"Local Extension Settings"/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log; mkdir -p ~/Portable; cp /usr/bin/tac ~/Portable/chat'
sleep 34; echo "keys: $($T status --json | jq -c '.alerts.latest[0]|keys' 2>/dev/null)"
try TW-FIL-021 "a program reads MetaMask" a 'cat ~/.config/google-chrome/Default/"Local Extension Settings"/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log'
sleep 6; try TW-FIL-022 "a portable chat reads its session" a '~/Portable/chat ~/.local/share/TelegramDesktop/tdata/key_datas'
sleep 14; $T approve --right sessions --program $D/Portable/chat --yes; cat /etc/tracewarden/approvals.json | head -12; $T approve; sleep 3; systemctl restart tw-sensor; sleep 34
b=$(count TW-FIL-022); a '~/Portable/chat ~/.local/share/TelegramDesktop/tdata/key_datas'; sleep 6; echo "again, approved: $b then $(count TW-FIL-022)"
try TW-FIL-004 "the same program reads the passwords of Chrome" a '~/Portable/chat ~/.config/google-chrome/Default/"Login Data"'
try TW-FIL-021 "and a wallet" a '~/Portable/chat ~/.bitcoin/wallet.dat'
$T approve --right wallets --program /usr/bin/python3 --yes; $T approve --right wallets --program /usr/bin/cat --yes
sed -i 's#tw.approvals/2#tw.approvals/1#; s#"sessions"#"tokens"#' /etc/tracewarden/approvals.json; sleep 3; echo "version 1:"; $T approve; $T status | grep -i approv
latest | head -8; LANG=fr_FR.UTF-8 LC_ALL=fr_FR.UTF-8 $T learn TW-FIL-021 | head -12; $T learn wallets-sessions | head -5; journalctl -b -u tw-core -u tw-sensor --no-pager -o cat | grep -aE "ERROR| WARN " | grep -v "alert id" | cut -c1-200 | sort | uniq -c | head; denied
