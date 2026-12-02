#!/bin/bash
# Remove every system-level test item the pershunt labs planted, and nothing
# else. Only com.pershunt.lab.* is touched.
#
# Run with sudo:  sudo lab/cleanup_system.sh
set -euo pipefail
shopt -s nullglob

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: this removes a system LaunchDaemon." >&2
    exit 1
fi
if [ -z "${SUDO_USER:-}" ] || [ "$SUDO_USER" = "root" ]; then
    echo "Run this via 'sudo' from your normal account, not as a root login." >&2
    exit 1
fi

removed=0

# System plists we planted (daemons, and any system agents).
for plist in /Library/LaunchDaemons/com.pershunt.lab.*.plist \
             /Library/LaunchAgents/com.pershunt.lab.*.plist; do
    launchctl bootout "system/$(basename "$plist" .plist)" 2>/dev/null || true
    rm -- "$plist"
    echo "removed $plist"
    removed=$((removed + 1))
done

# Jobs still loaded in the system domain whose plist was already deleted by hand.
for label in $(launchctl list | awk '$3 ~ /^com\.pershunt\.lab\./ { print $3 }'); do
    launchctl bootout "system/$label" 2>/dev/null || true
    echo "unloaded $label"
    removed=$((removed + 1))
done

# The user's lab folder (owned by SUDO_USER, not root).
USER_HOME=$(eval echo "~$SUDO_USER")
if [ -d "$USER_HOME/pershunt-lab" ]; then
    rm -r -- "$USER_HOME/pershunt-lab"
    echo "removed $USER_HOME/pershunt-lab"
    removed=$((removed + 1))
fi

if [ "$removed" -eq 0 ]; then
    echo "nothing to clean up"
fi
