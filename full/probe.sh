if [ "$1" = first ]; then
  uname -r; rpm -q gnome-shell mutter pipewire; dnf -y -q install bpftrace evtest libinput-utils python3-gobject gstreamer1-plugins-base pipewire-gstreamer >/dev/null 2>&1
  ls -l /dev/input /dev/hidraw* /dev/uinput /dev/fb0 /dev/dri 2>&1; for e in /sys/class/input/event*; do echo "$(basename $e) $(cat $e/device/name) key=$(cat $e/device/capabilities/key) $(grep -h ID_INPUT /run/udev/data/c$(cat $e/dev) | tr '\n' ' ')"; done
  getfacl -p /dev/input/event* 2>/dev/null | grep -E "file|user:[a-z]"; echo "holding them:"; for p in /proc/[0-9]*; do ls -l $p/fd 2>/dev/null | grep -oE '/dev/(input/\S+|hidraw\S+|uinput)' | sort -u | tr '\n' ' ' | sed "s|^|  $(readlink $p/exe) |;s|$|\n|" ; done | grep /dev/
fi
[ "$1" = trace ] && exec bpftrace -q -e 'tracepoint:syscalls:sys_enter_openat { $p=str(args.filename); if (strncmp($p,"/dev/input/",11)==0 || strncmp($p,"/dev/hidraw",11)==0 || strncmp($p,"/dev/uinput",11)==0) { printf("%s uid %d %s flags %x\n", comm, uid, $p, args.flags); } }'
true
