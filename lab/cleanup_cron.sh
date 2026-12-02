#!/bin/bash
# Restore the crontab after the Lesson 4 lab.
# Prefers the exact backup; otherwise removes only lines marked # pershunt-lab.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this as yourself, not with sudo." >&2
    exit 1
fi

BAK="$HOME/cron.pershunt-bak"

if [ -e "$BAK" ]; then
    if [ -s "$BAK" ]; then
        crontab "$BAK"                 # restore the exact original
        echo "restored your crontab from $BAK"
    else
        crontab -r 2>/dev/null || true  # there was no crontab before
        echo "removed the crontab (you had none before the lab)"
    fi
    rm -f "$BAK"
    exit 0
fi

# No backup: strip only the marked lines.
current=$(crontab -l 2>/dev/null || true)
if printf '%s\n' "$current" | grep -q '# pershunt-lab'; then
    remaining=$(printf '%s\n' "$current" | grep -v '# pershunt-lab')
    if [ -n "$remaining" ]; then
        printf '%s\n' "$remaining" | crontab -
    else
        crontab -r 2>/dev/null || true
    fi
    echo "removed lines marked # pershunt-lab from your crontab"
else
    echo "nothing to clean up"
fi
