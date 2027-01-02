gh run download $(cat full/run-id) -n rpm -D /tmp/rpm || exit 1; find /tmp/rpm -mindepth 2 -name '*.rpm' -exec mv -t /tmp/rpm {} +; ls /tmp/rpm
qemu-img create -q -f qcow2 -b $V/base.qcow2 -F qcow2 $V/os.qcow2; boot $V/os.qcow2
scp $O -i $V/key -P 2222 full/guest.sh full/fwo.sh /tmp/rpm/*.rpm root@127.0.0.1:/root/
r 'bash /root/guest.sh install' | tail -4; echo "######## go"; r 'bash /root/fwo.sh'; echo "######## end"; sudo pkill qemu
