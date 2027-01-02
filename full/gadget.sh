# gadget.sh stick|evil : a USB device made by the kernel of this machine
set -e
modprobe libcomposite; mount | grep -q configfs || mount -t configfs none /sys/kernel/config
G=/sys/kernel/config/usb_gadget/g; 
if [ -d $G ]; then echo "" > $G/UDC || true; sleep 1; else mkdir $G; fi
cd $G; echo 0x1209 > idVendor; echo 0x7777 > idProduct; mkdir -p strings/0x409 configs/c.1/strings/0x409
echo 0123456789AB > strings/0x409/serialnumber; echo "Friendly" > strings/0x409/manufacturer; echo "Nice Flash Drive" > strings/0x409/product
mkdir -p functions/mass_storage.0; echo 1 > functions/mass_storage.0/lun.0/removable; echo /mnt/vm/stick2.img > functions/mass_storage.0/lun.0/file || true
ln -sf $G/functions/mass_storage.0 configs/c.1/ 2>/dev/null || true
if [ "$1" = evil ]; then mkdir -p functions/hid.0; cd functions/hid.0; echo 0 > protocol; echo 0 > subclass; echo 8 > report_length
printf '\x05\x01\x09\x06\xa1\x01\x05\x07\x19\xe0\x29\xe7\x15\x00\x25\x01\x75\x01\x95\x08\x81\x02\x95\x01\x75\x08\x81\x03\x95\x05\x75\x01\x05\x08\x19\x01\x29\x05\x91\x02\x95\x01\x75\x03\x91\x03\x95\x06\x75\x08\x15\x00\x25\x65\x05\x07\x19\x00\x29\x65\x81\x00\xc0' > report_desc
cd $G; ln -sf $G/functions/hid.0 configs/c.1/; fi
ls /sys/class/udc | head -1 > UDC; sleep 1; lsusb
