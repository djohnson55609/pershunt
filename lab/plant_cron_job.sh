#!/bin/bash
# Lesson 4 lab: add one harmless marked cron job so the cron check has
# something to flag. The entry is inert: @reboot only fires at boot, and you
# remove it first. Restore with lab/cleanup_cron.sh.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this as yourself, not with sudo: it edits your own crontab." >&2
    exit 1
fi

BAK="$HOME/cron.pershunt-bak"
MARK="@reboot /tmp/pershunt-demo  # pershunt-lab"

if [ -e "$BAK" ]; then
    echo "$BAK already exists — a previous lab wasn't cleaned up." >&2
    echo "Run lab/cleanup_cron.sh first." >&2
    exit 1
fi

# Back up the current crontab. An empty file is fine and records "no crontab".
crontab -l > "$BAK" 2>/dev/null || true

# Reinstall the current crontab plus the marked line.
if ! ( cat "$BAK"; echo "$MARK" ) | crontab - ; then
    echo "crontab failed — macOS may need Full Disk Access for Terminal" >&2
    echo "(System Settings > Privacy & Security > Full Disk Access)." >&2
    rm -f "$BAK"
    exit 1
fi

echo "added to your crontab: $MARK"
echo "backup of your original: $BAK"
echo "now run: python3 pershunt.py --only cron"
