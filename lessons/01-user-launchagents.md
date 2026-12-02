# Lesson 1 — User LaunchAgents

## 1. What it is

On macOS the first process the kernel starts is **launchd** (PID 1). It plays
the role systemd plays on Linux: it starts system services at boot, starts
per-user jobs at login, restarts jobs that crash, and starts jobs on demand
(on a timer, when a file changes, when a network connection arrives).

launchd learns about jobs from **property list (plist) files**. A plist is
just a structured settings file — think of a `.service` unit file written as
XML.

A **LaunchAgent** is a job that runs **as the logged-in user, inside their
login session**. The ones in your own folder,

```
~/Library/LaunchAgents/
```

are loaded automatically every time you log in, and **you need no admin
rights to add one**. That last part is why attackers love this folder.

Check it now:

```bash
ls -la ~/Library/LaunchAgents
```

On a Mac where no app has ever installed a LaunchAgent, this prints
`No such file or directory`: macOS only creates the folder the first time
something needs it. A missing folder is itself a finding: nothing has ever
persisted here.

## 2. What you already know

| macOS | Windows | Linux |
|-------|---------|-------|
| `~/Library/LaunchAgents/*.plist` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` key, or a per-user Scheduled Task | a `systemctl --user` unit in `~/.config/systemd/user/` |
| `launchctl` | `reg`, `schtasks`, Task Scheduler | `systemctl --user` |

Lesson 2 covers the system-wide versions (LaunchDaemons ≈ Windows services /
systemd system services).

## 3. Anatomy of a launchd plist

The keys you'll see most:

| Key | Meaning |
|-----|---------|
| `Label` | The job's unique name, reverse-DNS style (`com.example.updater`). By convention the file is named `<Label>.plist`. |
| `ProgramArguments` | The command to run, as a list: first item is the program, the rest are its arguments. |
| `Program` | Optional. If present, this is the program, and `ProgramArguments` only supplies arguments. |
| `RunAtLoad` | `true` = run as soon as the job is loaded — for a user agent, that means at login. |
| `KeepAlive` | `true` = if it exits, start it again. Malware uses this to stay running. |
| `StartInterval` | Run every N seconds. |
| `StartCalendarInterval` | Run at clock times (like cron). |
| `WatchPaths` | Run whenever one of these files/folders changes. |
| `Disabled` | `true` = launchd ignores it (can be overridden). |

Plists come in two formats: **XML** (readable text) and **binary** (not
readable with `cat`). launchd accepts both.

## 4. Lab — plant, watch, inspect, remove

Every command below is something you type yourself. The test agent does only
one thing: append the current date to a log file, so you can *prove* it ran.
Its label starts with `com.pershunt.lab.` so it's easy to find and remove.

### 4.1 Make the folders

```bash
mkdir -p ~/pershunt-lab ~/Library/LaunchAgents
```

`-p` creates any missing parent folders and doesn't complain if a folder
already exists. The first is where the proof log goes; the second is the
LaunchAgents folder itself, in case it doesn't exist yet (see section 1).
An attacker's installer does exactly this same `mkdir -p` step.

### 4.2 Find your home folder's full path

launchd does **not** expand `~` or `$HOME` inside a plist, so the plist needs
the full path. Print yours:

```bash
echo $HOME
```

### 4.3 Write the plist

```bash
nano ~/Library/LaunchAgents/com.pershunt.lab.hello.plist
```

Paste this, replacing `/Users/YOU` with what `echo $HOME` printed. Save with
`Ctrl+O`, Enter, then exit with `Ctrl+X`.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.pershunt.lab.hello</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>date >> /Users/YOU/pershunt-lab/proof.log</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
```

Reading it: "a job called `com.pershunt.lab.hello` that runs
`/bin/sh -c 'date >> …/proof.log'`, once, as soon as it's loaded."

### 4.4 Check it before loading

```bash
plutil -lint ~/Library/LaunchAgents/com.pershunt.lab.hello.plist
```

`plutil` is Apple's plist tool. `-lint` checks the syntax; you want `OK`.

```bash
plutil -p ~/Library/LaunchAgents/com.pershunt.lab.hello.plist
```

`-p` pretty-prints it — this works on XML *and* binary plists.

### 4.5 Load it now (without logging out)

```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pershunt.lab.hello.plist
```

- `launchctl` is how you talk to launchd (like `systemctl`).
- `bootstrap` = load a job.
- `gui/$(id -u)` is the **domain**: your graphical login session. `id -u`
  prints your numeric user ID (usually 501 for the first user on a Mac).
  System-wide jobs live in the `system` domain instead (Lesson 2).

Did it run?

```bash
cat ~/pershunt-lab/proof.log
```

You should see one date line.

**Watch for the notification.** macOS 13 and later shows a "Background Items
Added" notification when a new LaunchAgent appears. Open **System Settings →
General → Login Items & Extensions** and look under *Allow in the Background*
— your job (shown as `sh`, or an unidentified developer) is listed there.
This is a defense Apple added because of exactly this technique. Note what it
shows and what it doesn't.

### 4.6 Inspect it the way an investigator would

```bash
launchctl list | grep pershunt
```

Columns: PID (`-` when not running), last exit status, label. Your job ran
once and exited with status 0.

```bash
launchctl print gui/$(id -u)/com.pershunt.lab.hello
```

The full picture launchd has of the job: its path, program, arguments,
state, last exit code, and how many times it has run.

### 4.7 Prove it persists

Log out (Apple menu → Log Out) and log back in, then:

```bash
cat ~/pershunt-lab/proof.log
```

A **second** date line means launchd re-ran it at login with no help from
you. That is persistence.

### 4.8 Who signed the program?

macOS uses **code signing** to say who made a program. Check the one your
job runs:

```bash
codesign -dv --verbose=2 /bin/sh
```

- `-d` display, `-v` verbose. (codesign prints to stderr; that's normal.)
- `Authority=Software Signing` → `Apple Code Signing Certification Authority`
  → `Apple Root CA` is the chain of trust: this is Apple's own binary.

Your job runs a trusted Apple program — **with attacker-chosen arguments**.
That's why "signed by Apple" never means "safe" on its own.

Now see what unsigned and ad-hoc look like. Your Mac is Intel, where the
compiler doesn't sign anything automatically:

```bash
printf 'int main(void){return 0;}\n' > ~/pershunt-lab/t.c
clang -o ~/pershunt-lab/t ~/pershunt-lab/t.c
codesign -dv ~/pershunt-lab/t
```

You'll see `code object is not signed at all`. Now sign it with **no
identity** (an "ad-hoc" signature — proves the file wasn't altered, but not
who made it):

```bash
codesign -s - ~/pershunt-lab/t
codesign -dv ~/pershunt-lab/t
```

Look for `Signature=adhoc`. Real apps from outside the App Store are signed
with a **Developer ID** (`Authority=Developer ID Application: Company Name
(TEAMID)`). Unsigned and ad-hoc programs in startup locations are worth a
closer look.

### 4.9 Binary plists

```bash
cp ~/Library/LaunchAgents/com.pershunt.lab.hello.plist ~/pershunt-lab/copy.plist
plutil -convert binary1 ~/pershunt-lab/copy.plist
cat ~/pershunt-lab/copy.plist
plutil -p ~/pershunt-lab/copy.plist
file ~/pershunt-lab/copy.plist
```

`cat` shows mostly garbage; `plutil -p` still reads it; `file` names the
format. A defender who only greps plists as text will miss things in binary
ones — your tool must read both.

### 4.10 Remove everything

```bash
launchctl bootout gui/$(id -u)/com.pershunt.lab.hello
rm ~/Library/LaunchAgents/com.pershunt.lab.hello.plist
rm -r ~/pershunt-lab
launchctl list | grep pershunt
```

`bootout` unloads the job (the opposite of `bootstrap`). Removing only the
file would leave it loaded until your next logout. The last command should
print nothing.

## 5. The attacker's view

Why this folder is attractive:

- **No admin needed.** Any code running as you can write here.
- **Survives reboots** and runs every login.
- **Easy to hide in plain sight**, using tricks like:
  - a label that looks like Apple's: `com.apple.updater.plist` (real Apple
    agents live under `/System`, not in your home folder)
  - a program in a hidden folder (`~/.cache/…`) or a shared/temporary folder
    (`/Users/Shared`, `/tmp`)
  - a one-liner through a trusted interpreter: `/bin/bash -c "curl … | sh"`
    or `osascript -e …` — the program is signed by Apple; the payload is in
    the arguments
  - `KeepAlive` so it comes back if killed
  - a binary plist so simple text searches miss it

These are the traits `pershunt` will flag.

Defender's note: macOS's Background Items notification and the Login Items
& Extensions list are the built-in counterparts — but they show a name, not
the full command line. That gap is what a tool like `pershunt` fills.

## 6. Check yourself

1. Your job ran once and stopped. Which key would make launchd restart it
   every time it exits?
2. Why does the plist contain your full home path instead of `~`?
3. You deleted a LaunchAgent's plist but the job still shows in
   `launchctl list`. Why, and what command fixes it?
4. A LaunchAgent runs `/bin/bash`, which is signed by Apple. Is it safe?
   What would you look at next?
5. What's the Windows equivalent of `~/Library/LaunchAgents`, and the Linux
   one?
