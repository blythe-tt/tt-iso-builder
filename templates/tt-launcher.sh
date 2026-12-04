#!/bin/bash
SHARE="//192.168.0.206/install/Scripts"
MOUNT_POINT="/mnt/scripts"
SCRIPT="$MOUNT_POINT/tt_capture.py"

mkdir -p "$MOUNT_POINT"

echo "Waiting for network and server1..."
for i in $(seq 1 30); do
    if ping -c 1 -W 1 192.168.0.206 >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# Mount the share (change 'guest' to 'credentials=/etc/samba/creds' if auth is required)
if ! mountpoint -q "$MOUNT_POINT"; then
    mount -t cifs "$SHARE" "$MOUNT_POINT" -o credentials=/etc/samba/creds,ro,vers=3.0 || \
    mount -t cifs "$SHARE" "$MOUNT_POINT" -o credentials=/etc/samba/creds,ro
fi

if [ -f "$SCRIPT" ]; then
    exec /usr/bin/python3 "$SCRIPT"
else
    echo "ERROR: Could not find $SCRIPT on $SHARE."
    echo "Press Enter to open nmtui (Wi-Fi/Network setup), or Ctrl+C to retry..."
    read -r
    nmtui
    exit 1
fi