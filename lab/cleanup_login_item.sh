#!/bin/bash
# Remove the Calculator login item the Lesson 5 lab added.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this as yourself, not with sudo." >&2
    exit 1
fi

# Delete it; ignore "not found" so cleanup is safe to run twice.
osascript -e 'tell application "System Events" to delete login item "Calculator"' 2>/dev/null || true

if osascript -e 'tell application "System Events" to get the name of every login item' 2>/dev/null | grep -qi "Calculator"; then
    echo "a 'Calculator' login item is still present — remove it in" >&2
    echo "System Settings > General > Login Items & Extensions." >&2
    exit 1
fi

echo "removed the 'Calculator' login item (or there was none)"
