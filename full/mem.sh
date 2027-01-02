#!/bin/bash
# Runs in the guest: what the memory of tw-sensor is made of.
G=/sys/fs/cgroup/system.slice/tw-sensor.service
echo "######## $1, $(cut -d. -f1 /proc/uptime) s after the start"
echo "current $(( $(cat $G/memory.current)/1048576 )) MB, peak $(( $(cat $G/memory.peak)/1048576 )) MB, max $(( $(cat $G/memory.max)/1048576 )) MB"
awk '$2>1048576 && $1 ~ /^(anon|file|kernel|kernel_stack|pagetables|percpu|sock|vmalloc|slab|slab_reclaimable|slab_unreclaimable|shmem)$/ {printf "  %s %d MB\n",$1,$2/1048576}' $G/memory.stat
echo "  events: $(tr '\n' ' ' < $G/memory.events)"
echo "  rss of the process: $(awk '/VmRSS|RssAnon/{printf "%s %d MB  ",$1,$2/1024}' /proc/$(systemctl show -p MainPID --value tw-sensor)/status)"
P=$(systemctl show -p MainPID --value tw-sensor); echo "  inotify watches: $(cat /proc/$P/fdinfo/* 2>/dev/null | grep -c '^inotify wd'), fanotify marks: $(cat /proc/$P/fdinfo/* 2>/dev/null | grep -c '^fanotify ino\|^fanotify mnt\|^fanotify sdev')"
grep -E "^(dentry|btrfs_inode|ext4_inode_cache|xfs_inode|inode_cache|proc_inode_cache|inotify_inode_mark|fanotify_mark|kmalloc)" /proc/slabinfo | awk '{m=$3*$4/1048576; if(m>8) printf "  whole machine: %s %d MB\n",$1,m}' | head -12
