# pershunt — macOS Persistence Hunter

`pershunt` finds everything set to start automatically on a Mac — the places
attackers use to survive a reboot — and explains each one, with its Windows
and Linux equivalent. It flags suspicious traits and checks who signed each
program. **It only reads; it never changes, loads or removes anything.**

It is built one lesson at a time alongside hands-on labs in
[`lessons/`](lessons/): each location is first explored by hand in Terminal,
then a check for it is added to the tool.

**Status:** complete — all six lessons done.

| Lesson | Location | Status |
|--------|----------|--------|
| 1 | User LaunchAgents (`~/Library/LaunchAgents`) | done |
| 2 | System LaunchAgents and LaunchDaemons | done |
| 3 | Shell startup files | done |
| 4 | cron and scheduled jobs | done |
| 5 | Login Items and background items | done |
| 6 | Snapshots and diff | done |

## Requirements

macOS and Python 3.9 or newer (Apple's system `python3` is enough). There is
nothing to install: it uses only the standard library.

```bash
git clone https://github.com/djohnson55609/pershunt.git
cd pershunt
python3 pershunt.py
```

## Usage

```bash
python3 pershunt.py             # full report, with explanations
python3 pershunt.py --brief     # hide the explanations
python3 pershunt.py --json      # machine-readable output
python3 pershunt.py --only launchd
python3 pershunt.py --only shell       # just the shell startup files
python3 pershunt.py --only cron        # just cron and scheduled jobs
python3 pershunt.py --only btm         # just Login Items / background items
python3 pershunt.py --include-system   # also read Apple's ~850 /System items

python3 pershunt.py --save-snapshot base.json   # record a baseline
python3 pershunt.py --diff base.json            # what changed since the baseline
```

### Tracking changes over time

`--save-snapshot FILE` writes the current findings to a JSON baseline;
`--diff FILE` re-runs the checks and reports what is **added**, **removed**, or
**changed** since. Both honor `--only` and `--include-system`, so
`--only launchd` needs no `sudo`, while a full baseline is
`sudo python3 pershunt.py --save-snapshot FILE`.

A finding's identity for matching is `(location, source, name)`; a finding in
both runs counts as *changed* when its command, schedule, signature, or flags
differ. Caveat: shell and cron findings are named by line number, so inserting
a line above one reads as the old line removed and a new one added.

Without `sudo`, `pershunt` reads everything it can and skips the rest. Run it
with `sudo` to also read locations a normal user can't — notably the
Background Task Management database (`sfltool dumpbtm` needs root), so the
Login Items section is skipped unless you run `sudo python3 pershunt.py`.

Sample output, with the Lesson 1 test agent planted:

```
== User LaunchAgents ==
  Jobs that launchd starts inside your login session, running as you. Anything
  in ~/Library/LaunchAgents is loaded at every login, and adding one needs no
  admin rights, which makes it a favourite for attackers. Windows: the HKCU
  Run key or a per-user scheduled task. Linux: a systemd --user unit.

  com.pershunt.lab.hello
    file:      /Users/alice/Library/LaunchAgents/com.pershunt.lab.hello.plist
    runs:      /bin/sh -c 'date >> /Users/alice/pershunt-lab/proof.log'
    trigger:   at load (login)
    runs as:   user
    signature: apple (Software Signing)
    ! runs inline code

1 item, 1 flagged. Flags are hints, not verdicts.
```

### What it checks for each item

- **What runs**: the program and its arguments, quoted so you can paste them.
- **When**: at login, kept alive, on a timer, on a schedule, when files
  change, on a network connection.
- **Signature**: `apple`, `developer` (with the signer's name), `adhoc`,
  `unsigned`, `missing`, `not-a-binary` (scripts), or `unknown`.
- **Who it runs as**: a user, or `root` for a daemon (honouring the plist's
  `UserName` key).
- **Flags**: program in a temporary/shared or hidden folder; missing,
  unsigned or ad-hoc signed program; an interpreter running inline code
  (`sh -c`, `osascript -e`, …); a label that doesn't match its file name or
  imitates Apple's `com.apple.*`; a relative program path; no program; an
  unreadable plist; and **runs as root but the file is writable by a non-root
  user** — a privilege-escalation risk (Lesson 2). Label flags are turned off
  for Apple's SIP-protected `/System` items.

Flags are hints, not verdicts: plenty of legitimate software trips one.

### Locations scanned

| Section | Folder | Runs as |
|---------|--------|---------|
| User LaunchAgents | `~/Library/LaunchAgents` | you |
| System LaunchAgents | `/Library/LaunchAgents` | each user |
| System LaunchDaemons | `/Library/LaunchDaemons` | root (unless `UserName`) |
| `/System …` (with `--include-system`) | `/System/Library/Launch*` | Apple's own |
| Shell startup files | `~/.zshrc`, `~/.zprofile`, … and `/etc` versions (zsh and bash) | you / all users |
| Cron and scheduled jobs | your `crontab`, `/etc/crontab`, `/etc/cron.d`, `periodic` (if present) | you / the job's user / root |
| Login Items and background items | the Background Task Management database (`sfltool dumpbtm`) | you / root / all users |

Login Items / background items are read from macOS's Background Task
Management database and reported **one finding per item** (flagged or not),
with the UID scope, the type (`login item`, `app`, `developer`, or a `legacy`
daemon/agent — the same ones from Lesson 2), and the developer. Flags:
`runs hidden from the Login Items list`, `no identified developer`, and
`registered via the legacy ServiceManagement API`.

Cron reports one finding **per scheduled job** (flagged or not — a job is
itself a persistence entry). Each job's command is run through the same shell
detectors above, plus cron-specific flags: `runs at every reboot` (`@reboot`)
and a command whose program is in a temporary/shared folder. The `periodic`
dirs are scanned only if they still exist (they were removed in current macOS).

Shell findings are reported **per line**: each suspicious line is shown with
when its file runs and why it was flagged — downloads-and-runs (`curl … | sh`),
decode/eval of hidden code, a `/dev/tcp` reverse shell, an override of an auth
command (a fake `sudo`/`ssh`), a background launch, a `PATH` prepended with an
unusual directory, a `source` from a temp/shared location, or a startup file
writable by other users.

Each startup file is also fingerprinted whole (in `--json` output), and so are
the files it loads with a fully named `source` or `.` line, one level deep.
[Menu Bar Security Monitor](https://github.com/djohnson55609/menu-bar-security)
uses these to notice changes.

## What I learned

- **A signature describes the program, not the command.** `/bin/sh -c '…'`
  shows as signed by Apple, whatever the script does.
- **The scanner is a target.** One hostile plist could hide every other launch
  item, and a huge file or a FIFO could stall a scan. Each needed its own fix.
- **A list of what runs is only half the answer.** The command can stay the same
  while the file behind it is rewritten, so contents have to be fingerprinted.

## Labs

The `lab/` scripts repeat the hands-on lessons quickly:

```bash
lab/plant_user_agent.sh          # Lesson 1: plant the user test agent
lab/cleanup.sh                   # Lesson 1: remove user test items

sudo lab/plant_system_daemon.sh  # Lesson 2: plant a root daemon (needs sudo)
sudo lab/cleanup_system.sh       # Lesson 2: remove system test items (needs sudo)

lab/plant_shell_lines.sh         # Lesson 3: add marked lines to ~/.zshrc
lab/cleanup_shell.sh             # Lesson 3: restore ~/.zshrc from its backup

lab/plant_cron_job.sh            # Lesson 4: add a marked @reboot crontab line
lab/cleanup_cron.sh              # Lesson 4: restore the crontab from its backup

lab/plant_login_item.sh          # Lesson 5: add Calculator as a login item
lab/cleanup_login_item.sh        # Lesson 5: remove it
```

Safety rules for everything in `lab/`:

- Test items are named `com.pershunt.lab.*`; cleanup touches nothing else.
- A test item's only action is appending a line to `~/pershunt-lab/proof.log`.
- The Lesson 1 scripts refuse to run as root; the Lesson 2 scripts require
  `sudo` (they plant a system daemon) and you type your own password.
- The Lesson 2 daemon deliberately runs a user-owned script, so `pershunt`
  has the privilege-escalation case to flag; the guide shows how to fix it.
- The Lesson 3 lines are inert (defining an alias runs nothing); the script
  backs up `~/.zshrc` first and `cleanup_shell.sh` restores it exactly.
- The Lesson 4 crontab line is inert (`@reboot` fires only at boot, and you
  remove it first); the script backs up your crontab and `cleanup_cron.sh`
  restores it (or removes it if you had none).
- The Lesson 5 scripts add and remove Apple's Calculator as a login item via
  `osascript`; the first run triggers a one-time Automation permission prompt,
  and `plant_login_item.sh` refuses if a `Calculator` login item already exists.

## Experiments (answers from the Lesson 2 labs)

- launchd searches its own `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`) for a bare
  program name, so a non-absolute program is flagged, not assumed missing.
- launchd loads symlinked plists, so `pershunt` follows symlinks when scanning
  and when judging a program's real location.

## Tests

```bash
python3 -m unittest -v
```

Standard library only; runs on Apple's system Python 3.9. Tests never read
or change the real system.

The tests and a secret scan (Trivy) also run on every push in CI, defined in
[`.gitea/workflows/tests.yml`](.gitea/workflows/tests.yml). That workflow is
written for the self-hosted Gitea server I run at home, so it does not run on
GitHub.

## Later ideas

- Verify signatures (`codesign --verify`), not just describe them
- Kernel and system extensions
- Configuration profiles
- Authorization plugins
- Browser extensions
- TCC privacy permissions

## License

MIT. See [`LICENSE`](LICENSE).
