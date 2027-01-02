# watch.sh PART : as root in the machine
export LC_ALL=C.UTF-8; T=tracewarden; W=$1; source <(sed '/^case /,$d' /root/guest.sh); R=TW-PHY-015
kbd=$(ls /dev/input/by-path/*-kbd | head -n 1)
who(){ find /var/lib/tracewarden/journal -type f | xargs cat | grep -aoE '"actor":\{[^{}]*\},"target":\{[^{}]*"secret":"keyboard"' | sed -E 's/.*"exe":"([^"]*)".*"path":"([^"]*)".*/  \1 \2/' | sort | uniq -c; }
use(){ local what=$1 b=$(count $R); shift; "$@" >/tmp/o 2>&1; sleep 3; local n=$(count $R); printf '%s  %s\n' "$([ "$b" = "$n" ] && echo quiet || echo "ALERT $b $n")" "$what"; }
case_start(){ cat /etc/fedora-release; rpm -q tracewarden; systemctl is-active tw-core tw-sensor tw-act; systemctl show tw-sensor -p DeviceAllow --value; echo "keyboard $kbd $(readlink -f $kbd)"; journalctl -b -u tw-sensor -o cat --no-pager | grep -a "watching who opens" ; echo "who had it when the sensor started, and since:"; who; echo "alerts $(count $R)"; }
case_plugged(){ ls -l /dev/hidraw* /dev/input/by-id/ 2>&1; journalctl -b -u tw-sensor -o cat --no-pager | grep -a "watching who opens" | tail -3; echo "alerts $(count $R)"; }
case_honest(){
  use "udev looks at all again" bash -c 'udevadm trigger; udevadm settle'
  use "libinput lists" libinput list-devices
  use "evtest lists, and is left" bash -c 'timeout 0.5 evtest < /dev/null'
  use "security keys are looked for" bash -c 'fido2-token -L; systemd-cryptenroll --fido2-device=list'
  use "brltty, five seconds" bash -c 'timeout 5 brltty -b no -n'
  use "cat of the names" bash -c 'cat /proc/bus/input/devices /sys/class/input/event*/device/name'
  use "sensor starts again" bash -c 'systemctl restart tw-sensor; sleep 5'
  use "GNOME leaves and comes back" bash -c 'systemctl restart gdm; sleep 40'
  who; }
case_keys(){
  try $R "as in the sheet" sh -c 'sleep 3 < $(ls /dev/input/by-path/*-kbd | head -n 1)'
  try $R "a script keeps it open, and reads nothing" python3 -c "import time; f=open('$kbd','rb',0); time.sleep(4)"
  h=$(for d in /sys/class/hidraw/*; do grep -qs fffffffffffffffe $d/device/input/*/capabilities/key && basename $d; done | head -1); echo "the other road: $h"
  cp /usr/bin/sleep /tmp/other; try $R "by its other road" sh -c "/tmp/other 3 < /dev/$h"
  usermod -aG input alice; cp /usr/bin/sleep /home/alice/mine; chown alice: /home/alice/mine; try $R "as alice, in the group input" runuser -l alice -c "~/mine 3 < $kbd"
  systemctl stop tw-sensor; cp /usr/bin/sleep /opt/before; (/opt/before 60 < $kbd &) ; sleep 2; try $R "it listened before the sensor started" systemctl start tw-sensor
  cp /usr/bin/sleep /usr/local/bin/my-keys; printf '[input]\nallow = ["/usr/local/bin/my-keys"]\n' > /etc/tracewarden/config.toml; systemctl restart tw-core; sleep 6; use "allowed by the owner" sh -c "/usr/local/bin/my-keys 4 < $kbd"
  latest | grep PHY; who; }
case_end(){ latest | tail -12; cost; echo "refused by SELinux:"; denied; journalctl -b -u tw-core -u tw-sensor --no-pager -o cat | grep -E "WARN|ERROR" | sort | uniq -c | head; $T learn TW-PHY-016 | head -4; }
case_$W
