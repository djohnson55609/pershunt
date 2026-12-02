#!/bin/bash
# Lesson 2 lab: plant a harmless root LaunchDaemon that runs a USER-owned
# script, to demonstrate (and let pershunt catch) the privilege-escalation
# risk of a root daemon running a file a non-root user can edit.
#
# Run it with sudo:  sudo lab/plant_system_daemon.sh
# Remove it with:    sudo lab/cleanup_system.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: this plants a system LaunchDaemon." >&2
    exit 1
fi
if [ -z "${SUDO_USER:-}" ] || [ "$SUDO_USER" = "root" ]; then
    echo "Run this via 'sudo' from your normal account, not as a root login." >&2
    exit 1
fi

USER_HOME=$(eval echo "~$SUDO_USER")
LAB="$USER_HOME/pershunt-lab"
LABEL="com.pershunt.lab.rootd"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

# The script the daemon runs, kept in the user's home and owned by the user:
# this is the deliberate weakness the lesson is about. The absolute log path
# is baked in, because as a daemon $HOME would be root's home.
mkdir -p "$LAB"
cat > "$LAB/rootjob.sh" <<EOF
#!/bin/sh
echo "\$(date): I am \$(whoami)" >> "$LAB/proof.log"
EOF
chmod +x "$LAB/rootjob.sh"
chown -R "$SUDO_USER" "$LAB"

# The plist itself is root-owned (we are root), which is correct and safe.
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
        <string>$LAB/rootjob.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
EOF

plutil -lint "$PLIST"
launchctl bootout "system/$LABEL" 2>/dev/null || true
launchctl bootstrap system "$PLIST"

echo "planted $PLIST (runs as root)"
echo "it runs user-owned $LAB/rootjob.sh  <-- the weakness pershunt flags"
echo "proof log: $LAB/proof.log"
