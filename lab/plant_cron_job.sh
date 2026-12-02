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

# Back up the current crontab, telling "no crontab" apart from a real error.
# Masking a read failure here would let us overwrite an existing crontab with
# just the marked line, so we abort instead.
err=$(mktemp)
if crontab -l > "$BAK" 2>"$err"; then
    :                                   # had a crontab, backed it up
elif grep -q "no crontab" "$err"; then
    : > "$BAK"                          # genuinely no crontab: empty backup
else
    echo "could not read your crontab; aborting so nothing is overwritten:" >&2
    cat "$err" >&2
    rm -f "$err" "$BAK"
    exit 1
fi
rm -f "$err"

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
