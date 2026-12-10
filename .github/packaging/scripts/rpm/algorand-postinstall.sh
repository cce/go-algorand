#!/bin/sh
# Post-installation script for the algorand .rpm package

# Set ownership of data directory
chown -R algorand:algorand /var/lib/algorand

# Systemd post-install actions (only if systemd is running)
if [ -d /run/systemd/system ]; then
    if [ "$1" -eq 1 ] 2>/dev/null; then
        # Initial installation ($1 is 1 for rpm)
        systemctl preset algorand.service >/dev/null 2>&1 || true
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
