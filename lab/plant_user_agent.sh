#!/bin/bash
# Lesson 1 lab: plant a harmless user LaunchAgent.
# Its only action is appending the date to ~/pershunt-lab/proof.log.
# Remove it with lab/cleanup.sh.
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this as yourself, not with sudo: user agents belong to your login session." >&2
    exit 1
fi

LABEL="com.pershunt.lab.hello"
AGENTS="$HOME/Library/LaunchAgents"
PLIST="$AGENTS/$LABEL.plist"
LAB="$HOME/pershunt-lab"

# The LaunchAgents folder may not exist yet on a Mac that has never had one.
mkdir -p "$LAB" "$AGENTS"

# launchd doesn't expand ~ or $HOME, so the full path is written in here.
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>date &gt;&gt; $LAB/proof.log</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
EOF

plutil -lint "$PLIST"
# If it's already loaded from an earlier run, unload it first; bootstrap
# refuses to load a job twice. The error when it isn't loaded is ignored.
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"

echo "planted $PLIST"
echo "proof log: $LAB/proof.log"
