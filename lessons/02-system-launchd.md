# Lesson 2 — System LaunchAgents and LaunchDaemons

Lesson 1 looked at `~/Library/LaunchAgents`: jobs in *your* folder that run as
*you*, with no admin rights. This lesson moves up to the system-wide
locations, where jobs are installed by an admin and some run **as root**.
That's a bigger prize for an attacker and a more serious thing for a
defender to get right.

## 1. The three system locations

| Folder | Runs as | When | Admin to install? | Windows ≈ | Linux ≈ |
|--------|---------|------|-------------------|-----------|---------|
| `/Library/LaunchAgents` | each user | that user's login | yes | HKLM `Run` key | `/etc/xdg/autostart` |
| `/Library/LaunchDaemons` | **root** (unless `UserName` says otherwise) | boot, before login | yes | a Windows **service** | a systemd **system** unit |
| `/System/Library/LaunchAgents` and `.../LaunchDaemons` | Apple's own | — | locked by SIP | built-in OS services | vendor unit files |

The key split:

- A **LaunchAgent** always runs in a logged-in user's session. The ones in
  `/Library` differ from Lesson 1's only in that an admin put them there for
  *everybody*.
- A **LaunchDaemon** runs with no user session at all, as **root**, starting
  at boot. This is the launchd equivalent of a Windows service or a systemd
  system unit.

Look, without changing anything (you can read these without `sudo`):

```bash
ls -le /Library/LaunchAgents /Library/LaunchDaemons
```

On a clean Mac both are empty and owned by `root:wheel` with mode `755`.

### System Integrity Protection (SIP)

The `/System/...` copies hold ~850 of Apple's own jobs. They're protected by
**SIP**: even root can't modify them, so malware can't hide there the way it
can in `/Library`. That's why `pershunt` skips them by default and only reads
them when you pass `--include-system`. SIP is the macOS cousin of a signed,
read-only system partition on Linux. Never turn SIP off for this lab.

## 2. Ownership is the whole game for a root daemon

A program that runs as root is only as trustworthy as the set of people who
can change it. The rule a defender checks:

> A root daemon's plist **and** the program it runs must be writable **only
> by root**.

If a normal user can edit either one, that user can make root run anything.
That's a classic local privilege-escalation finding on a real macOS
engagement. Lesson 1 taught the tool to read what a job runs; this lesson
teaches it to ask *who is allowed to change that*.

`ls -le` shows owner, group and mode. For a daemon you'd want to see
`root  wheel` and no write bit for group or other (e.g. `-rw-r--r--`).

## 3. Lab — plant a root daemon, see the weakness, remove it

This lab needs `sudo`. **You** type every `sudo` command and your own
password. Everything here is harmless: the test daemon only writes a line to
a log in your home folder. You remove it at the end.

### 3.1 A job that reports who it runs as

```bash
mkdir -p ~/pershunt-lab
cat > ~/pershunt-lab/rootjob.sh <<EOF
#!/bin/sh
echo "\$(date): I am \$(whoami)" >> "$HOME/pershunt-lab/proof.log"
EOF
chmod +x ~/pershunt-lab/rootjob.sh
echo "$HOME/pershunt-lab/rootjob.sh"
cat ~/pershunt-lab/rootjob.sh
```

Read that last `cat` carefully. The log path is your **real** home folder,
written out in full (e.g. `/Users/you/pershunt-lab/proof.log`), while
`$(date)` and `$(whoami)` are still there literally, to run later.

Why the full path and not `$HOME`? A daemon runs as **root**, so when it runs
this script, `$HOME` would be *root's* home (`/var/root`), not yours — and the
log would land somewhere you can't even see, or fail silently. The trick above
is an **unquoted** heredoc (`<<EOF`, no quotes): the shell expands `$HOME` now,
as *you*, baking your path in, but the backslashes keep `\$(date)` and
`\$(whoami)` for run time. (Lesson 1 baked the path straight into the plist for
the same reason.)

### 3.2 Write the daemon plist (as root)

```bash
sudo nano /Library/LaunchDaemons/com.pershunt.lab.rootd.plist
```

Paste this, replacing `/Users/YOU` with what the `echo` above printed:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.pershunt.lab.rootd</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>/Users/YOU/pershunt-lab/rootjob.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
```

Check it, then load it into the **system** domain (not `gui/` — this isn't
tied to your login):

```bash
sudo plutil -lint /Library/LaunchDaemons/com.pershunt.lab.rootd.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/com.pershunt.lab.rootd.plist
cat ~/pershunt-lab/proof.log
```

The log line says **I am root**. The daemon ran as root at load.

### 3.3 See the weakness (defender's view)

The plist is root-owned and safe. But look at what it runs:

```bash
ls -le ~/pershunt-lab/rootjob.sh
```

That script is in *your* home folder, owned by *you*. You can edit it — and
root runs it. Prove it:

```bash
echo "echo \"\$(date): edited by \$(whoami), ran as root\" >> \"$HOME/pershunt-lab/proof.log\"" >> ~/pershunt-lab/rootjob.sh
sudo launchctl kickstart -k system/com.pershunt.lab.rootd
cat ~/pershunt-lab/proof.log
```

(Same path trick as before: `$HOME` expands now, as you, so the new line
points at the same real log; `\$(date)` and `\$(whoami)` run later, as root.)

`kickstart -k` restarts the job. The new line shows your edit executing with
root's identity. Nothing here is harmful — it only writes to a log — but if
that script had said `rm -rf` or added an admin account, root would have run
*that*. This is exactly the misconfiguration `pershunt` will flag in the next
task: **runs as root, but the file is writable by a non-root user.**

The right fix is to keep anything a root daemon runs in a root-owned location
that only root can write, for example `/usr/local/libexec`, owned `root:wheel`
mode `755`. Moving the script there and pointing the plist at it removes the
weakness.

### 3.4 Inspect and remove

```bash
sudo launchctl print system/com.pershunt.lab.rootd
```

This is the full record launchd keeps: the program, its state, its last exit
code, the user it runs as. Then tear it all down:

```bash
sudo launchctl bootout system/com.pershunt.lab.rootd
sudo rm /Library/LaunchDaemons/com.pershunt.lab.rootd.plist
rm -r ~/pershunt-lab
sudo launchctl print system/com.pershunt.lab.rootd
```

The last command should error with "Could not find service" — proof it's
unloaded.

## 4. Two experiments (the open questions from Lesson 1)

These use a **user** agent, so no `sudo`. They answer how launchd treats two
inputs `pershunt` has to reason about.

### 4.1 Does launchd search `PATH` for a bare program name?

```bash
mkdir -p ~/Library/LaunchAgents ~/pershunt-lab
cat > ~/Library/LaunchAgents/com.pershunt.lab.bare.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.pershunt.lab.bare</string>
    <key>ProgramArguments</key><array><string>true</string></array>
    <key>RunAtLoad</key><true/>
</dict>
</plist>
EOF
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pershunt.lab.bare.plist
launchctl print gui/$(id -u)/com.pershunt.lab.bare
launchctl bootout gui/$(id -u)/com.pershunt.lab.bare
rm ~/Library/LaunchAgents/com.pershunt.lab.bare.plist
```

Does `print` show it resolving `true` to a path, or does it error?

**Answer:** launchd **does** search a `PATH` of its own —
`/usr/bin:/bin:/usr/sbin:/sbin` — for a bare name. `true` ran and exited 0;
a made-up name (`definitely_not_a_real_binary_xyz`) loaded but exited
`78: EX_CONFIG`, launchd's "couldn't find/exec it". So a bare `ProgramArguments[0]`
is not automatically broken: if it's on that standard PATH, it runs.

Because of this, `pershunt` flags a non-absolute program as
`relative program path` (it's unusual and worth a look) and reports its
signature as `unknown` rather than `missing` — launchd might well resolve it,
so we don't claim the program is absent.

### 4.2 Does launchd load a symlinked plist?

```bash
cat > ~/pershunt-lab/com.pershunt.lab.link.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.pershunt.lab.link</string>
    <key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
</dict>
</plist>
EOF
ln -s ~/pershunt-lab/com.pershunt.lab.link.plist ~/Library/LaunchAgents/com.pershunt.lab.link.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pershunt.lab.link.plist ; echo "exit: $?"
launchctl bootout gui/$(id -u)/com.pershunt.lab.link 2>/dev/null
rm ~/Library/LaunchAgents/com.pershunt.lab.link.plist
rm -r ~/pershunt-lab
```

Did `bootstrap` succeed (exit 0) or refuse?

**Answer:** launchd **does** load a symlinked plist — `bootstrap` returned 0
and the job ran. So `pershunt` is right to follow symlinks: it scans a
symlinked plist like any other, and when it judges the program path it looks
through symlinks too (that's the `os.path.realpath` step from the Lesson 1
fixes). A symlink in a Launch folder that points somewhere a non-root user can
write is itself worth noticing — a possible later flag.

## 5. Check yourself

1. A plist in `/Library/LaunchDaemons` has no `UserName` key. Who does its
   program run as, and when?
2. Why can't malware hide in `/System/Library/LaunchDaemons`?
3. A daemon runs as root and its plist is `root:wheel 0644`, but it runs
   `/Users/alice/tool`. Is this safe? Who could abuse it and how?
4. What's the difference between a LaunchAgent in `/Library` and a
   LaunchDaemon in `/Library`?
5. What did your two experiments show, and how should `pershunt` treat a bare
   program name and a symlinked plist because of it?
