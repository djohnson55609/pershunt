# pershunt — macOS Persistence Hunter

`pershunt` finds everything set to start automatically on a Mac — the places
attackers use to survive a reboot — and explains each one, with its Windows
and Linux equivalent. It flags suspicious traits and checks who signed each
program. **It only reads; it never changes, loads or removes anything.**

It is built one lesson at a time alongside hands-on labs in
[`lessons/`](lessons/): each location is first explored by hand in Terminal,
then a check for it is added to the tool.

**Status:** Lesson 1 (User LaunchAgents) done.

| Lesson | Location | Status |
|--------|----------|--------|
| 1 | User LaunchAgents (`~/Library/LaunchAgents`) | done |
| 2 | System LaunchAgents and LaunchDaemons | planned |
| 3 | Shell startup files | planned |
| 4 | cron and periodic | planned |
| 5 | Login Items and background items | planned |
| 6 | Snapshots and diff | planned |

## Usage

```bash
python3 pershunt.py            # full report, with explanations
python3 pershunt.py --brief    # hide the explanations
python3 pershunt.py --json     # machine-readable output
python3 pershunt.py --only launchd
```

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
- **Flags**: program in a temporary/shared or hidden folder; missing,
  unsigned or ad-hoc signed program; an interpreter running inline code
  (`sh -c`, `osascript -e`, …); a label that doesn't match its file name or
  imitates Apple's `com.apple.*`; no program; an unreadable plist.

Flags are hints, not verdicts: plenty of legitimate software trips one.

## Labs

The `lab/` scripts repeat the hands-on lessons quickly:

```bash
lab/plant_user_agent.sh   # plant the Lesson 1 test agent
lab/cleanup.sh            # remove every planted test item
```

Safety rules for everything in `lab/`:

- Test items are named `com.pershunt.lab.*`; cleanup touches nothing else.
- A test item's only action is appending the date to `~/pershunt-lab/proof.log`.
- The scripts refuse to run as root unless a lesson says otherwise.

## Tests

```bash
python3 -m unittest -v
```

Standard library only; runs on Apple's system Python 3.9. Tests never read
or change the real system.

## Later ideas

- Verify signatures (`codesign --verify`), not just describe them
- Kernel and system extensions
- Configuration profiles
- Authorization plugins
- Browser extensions
- TCC privacy permissions
