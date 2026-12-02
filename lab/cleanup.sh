#!/bin/bash
# Remove every test item the pershunt labs planted, and nothing else.
# Only files whose names start with com.pershunt.lab. are touched.
set -euo pipefail
shopt -s nullglob   # a pattern that matches nothing expands to nothing

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this as yourself, not with sudo." >&2
    exit 1
fi

removed=0
for plist in "$HOME"/Library/LaunchAgents/com.pershunt.lab.*.plist; do
    # Unload first; ignore the error if it isn't loaded right now.
    launchctl bootout "gui/$(id -u)" "$plist" 2>/dev/null || true
    rm -- "$plist"
    echo "removed $plist"
    removed=$((removed + 1))
done

# Jobs still loaded whose plist is already gone (deleted by hand without
# bootout). launchctl list's third column is the label.
for label in $(launchctl list | awk '$3 ~ /^com\.pershunt\.lab\./ { print $3 }'); do
    launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
    echo "unloaded $label"
    removed=$((removed + 1))
done

if [ -d "$HOME/pershunt-lab" ]; then
    rm -r -- "$HOME/pershunt-lab"
    echo "removed $HOME/pershunt-lab"
    removed=$((removed + 1))
fi

if [ "$removed" -eq 0 ]; then
    echo "nothing to clean up"
fi
