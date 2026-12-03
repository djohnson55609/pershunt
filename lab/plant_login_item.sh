#!/bin/bash
# Lesson 5 lab: add Apple's Calculator as a login item so the BTM check has a
# freshly-added background item to surface. Harmless and removed by
# lab/cleanup_login_item.sh.
#
# Uses AppleScript via osascript, so the first run triggers a one-time
# Automation prompt ("Terminal wants to control System Events") — approve it.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this as yourself, not with sudo: these are your own login items." >&2
    exit 1
fi

# Refuse if a Calculator login item already exists, so cleanup can't remove one
# the user set up themselves.
existing=$(osascript -e 'tell application "System Events" to get the name of every login item' 2>/dev/null || true)
if printf '%s' "$existing" | grep -qi "Calculator"; then
    echo "a 'Calculator' login item already exists — not touching it." >&2
    exit 1
fi

if ! osascript -e 'tell application "System Events" to make login item at end with properties {path:"/System/Applications/Calculator.app", hidden:true}' ; then
    echo "osascript failed — macOS may need Automation permission for your" >&2
    echo "terminal (System Settings > Privacy & Security > Automation)." >&2
    exit 1
fi

echo "added 'Calculator' as a login item"
echo "now run: python3 pershunt.py --only btm   (look for the Calculator entry)"
