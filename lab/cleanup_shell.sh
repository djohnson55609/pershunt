#!/bin/bash
# Restore ~/.zshrc after the Lesson 3 lab.
# Prefers the exact backup; otherwise removes only lines marked # pershunt-lab.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this as yourself, not with sudo." >&2
    exit 1
fi

RC="$HOME/.zshrc"
BAK="$HOME/.zshrc.pershunt-bak"

if [ -e "$BAK" ]; then
    mv "$BAK" "$RC"
    echo "restored $RC exactly from $BAK"
    exit 0
fi

if [ -e "$RC" ] && grep -q '# pershunt-lab' "$RC"; then
    tmp=$(mktemp)
    grep -v '# pershunt-lab' "$RC" > "$tmp"
    cat "$tmp" > "$RC"   # preserve the file's own permissions/inode
    rm -f "$tmp"
    echo "removed lines marked # pershunt-lab from $RC"
else
    echo "nothing to clean up"
fi
