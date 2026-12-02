# pershunt — macOS Persistence Hunter: Design

Date: 2026-12-01
Status: draft, awaiting approval

## Intent and the why

The user already knows Windows and Linux and wants to learn macOS from the
inside, with an eye on red teaming and penetration testing. This Mac is the
only Apple device they own, so the project exists to build knowledge, not to
produce a tool for other Macs.

The topic is **persistence**: the places where macOS starts programs
automatically. Attackers plant things in these places so they keep access
after a reboot, and defenders check the same places.

The project has two halves that support each other:

1. **Hands-on lessons.** For each autostart location, the user plants a
   harmless test item by hand in Terminal, watches macOS run it, inspects it
   with the native tools (`launchctl`, `plutil`, `codesign`, `crontab`,
   `sfltool`), and removes it.
2. **A Python tool, `pershunt`, that grows one lesson at a time.** It checks
   every location and prints a report that explains each finding in terms the
   user already knows from Windows and Linux.

## Goals

- By the end, the user can name every common macOS persistence location, say
  when macOS runs what's in it and with what privileges, map it to its Windows
  and Linux counterpart, and plant, inspect and remove an item there by hand.
- `pershunt` finds every item in those locations on this Mac, shows what each
  one runs and how it's triggered, checks the code signature, and flags
  suspicious traits.
- The repo is clean enough to show on GitHub as a portfolio piece, set to
  private until the user decides to show it, like portprobe.

## Non-goals

- Running on other Macs, working without admin in a portable way, or producing
  a shareable report file for an engagement. Only the user's own Mac matters.
- Removing or fixing anything. `pershunt` only reads and reports.
- Kernel/system extensions, configuration profiles, authorization plugins,
  browser extensions, TCC privacy permissions, and other deeper locations.
  These go on a "later" list in the README.
- Real malware samples of any kind.

## Anti-goals (failure even if it works)

- `pershunt` writes to, loads or unloads anything on the system.
- Planted test items are left behind or can't be found again reliably.
- A test item does anything beyond provably harmless logging.
- Anything touches `/System` or asks the user to turn off System Integrity
  Protection (SIP).
- The lessons turn into copy-paste with no understanding. Each command gets
  explained.

## Constraints

- **Environment:** macOS 15.8.3 (Sequoia), Apple's system Python 3.9.6, no
  Homebrew, no third-party packages. Standard library only. No 3.10+ syntax
  (no `match`, no `X | Y` type hints).
- **Starting state of this Mac:** no third-party LaunchAgents/LaunchDaemons
  (0 in `~/Library/LaunchAgents`, `/Library/LaunchAgents`,
  `/Library/LaunchDaemons`), no user crontab, a `~/.zshrc` exists. About 850
  Apple-owned plists sit under `/System/Library/Launch*`.
- **Root:** some lab steps (system-wide daemons, reading background-item data)
  need `sudo`. The user types `sudo` and their password themselves; Claude
  never enters passwords.
- **Working style:** each lesson's code is shown in full in chat (tests
  first), with the reasoning explained, the same as portprobe. Plain language.
- **Conventions copied from portprobe:** flat modules at the repo root, `tests/`
  using `unittest`, run with `python3 -m unittest -v`, a README with usage,
  and specs and plans under `docs/superpowers/`. Commits use the user's GitHub
  noreply address.

## Approaches considered

- **A. Lessons plus a modular tool that grows with them (chosen).** Each
  location gets a lesson guide, a check module of its own, and plant/cleanup
  scripts. One command runs every check. Trade-off: more files at the start,
  but each lesson is small, self-contained and easy to come back to after a
  break, and the layout reads like a real tool.
- **B. One growing script.** The same lessons, but every check lives in one
  `pershunt.py`. Simpler at first, but by lesson 4 it's one long file that's
  harder to read and to show. Rejected.
- **C. Existing tools first (KnockKnock, osquery), small script at the end.**
  Needs downloads and installs, and the user writes much less code. Rejected
  as the main path. KnockKnock stays an optional cross-check at the very end,
  only if the user chooses to download it.

The user picked **A**.

## Decided by the user

- Learn by **both** hand work in Terminal and building the tool, each lesson
  in that order: by hand first, then code.
- Approach A.
- Only this Mac is in scope.

## Proposed by Claude (user may correct)

- **Name:** `pershunt`, in `~/Projects/pershunt`.
- **Explain mode on by default.** Each report section opens with what the
  location is, when it runs, who it runs as, and its Windows/Linux
  equivalent. `--brief` hides those explanations.
- **`/System` skipped by default.** Those folders are SIP-protected and hold
  about 850 Apple items that would bury everything else. `--include-system`
  includes them. Lesson 2 explains why SIP makes them low-risk.
- **Test items are clearly marked and provably harmless.** Every planted item
  uses the label prefix `com.pershunt.lab.` or the marker comment
  `# pershunt-lab`. Its only action is to append a timestamped line to
  `~/pershunt-lab/proof.log`, so the user can see that persistence actually
  fired. `lab/cleanup.sh` removes only marked items and says what it removed.
- **By hand first, scripts second.** In each lesson the user plants the test
  item by typing the commands themselves. The `lab/plant_*.sh` script for
  that lesson is written afterward, from those same commands, so re-tests
  can be repeated quickly.
- **Git:** a local repo from the start. It goes to GitHub as a private repo
  only when the user asks, the same as portprobe.
- **macOS will notice.** Sequoia shows a "Background Items Added"
  notification when a new LaunchAgent appears. Lesson 1 points this out as
  a built-in defense and shows where it's listed in System Settings.
- **Snapshot identity (lesson 6):** an item is matched across snapshots by
  its source file plus name; "changed" means same identity, different
  program, arguments, trigger or signature.

## Lesson order

Each lesson = a guide in `lessons/NN-name.md` + a check module + plant and
cleanup steps + tests.

| # | Location | Windows ≈ | Linux ≈ | Needs sudo to plant? |
|---|----------|-----------|---------|----------------------|
| 1 | User LaunchAgents (`~/Library/LaunchAgents`) | HKCU Run key / per-user scheduled task | systemd `--user` service | No |
| 2 | System LaunchAgents and LaunchDaemons (`/Library/LaunchAgents`, `/Library/LaunchDaemons`) | HKLM Run key / Windows service | systemd system service | Yes |
| 3 | Shell startup files (`~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.zlogin`, `~/.zlogout`, bash equivalents, `/etc/zshrc`, `/etc/zprofile`, `/etc/zshenv`) | PowerShell profile | `.bashrc` / `.profile` | No (user files) |
| 4 | cron and periodic (`crontab`, `/etc/periodic/*`, `/etc/periodic.conf`, `/usr/local/etc/periodic`) | Scheduled Tasks | cron / anacron | No for user crontab |
| 5 | Login Items and background items (Background Task Management database, read with `sfltool dumpbtm`) | Startup folder / Task Manager "Startup apps" | XDG autostart `.desktop` files | Reading needs sudo |
| 6 | Snapshots and diff (no new location) | Autoruns "compare" | AIDE-style baseline | No |

Optional finale: download KnockKnock (only with the user's explicit OK) and
compare its findings with `pershunt`'s.

## How the tool works

### Layout

```
pershunt/
  pershunt.py        # command line entry point: runs checks, prints report
  finding.py         # Finding data class shared by every check
  signing.py         # code-signature check via `codesign`
  plists.py          # safe plist loading (XML and binary)
  check_launchd.py   # lessons 1-2
  check_shell.py     # lesson 3
  check_cron.py      # lesson 4
  check_btm.py       # lesson 5
  snapshot.py        # lesson 6
  report.py          # text report and --json output
  lab/               # plant_*.sh and cleanup.sh
  lessons/           # 01-user-launchagents.md ... 06-snapshots.md
  tests/
  docs/superpowers/  # specs and plans
```

### The Finding record

Each check returns a list of `Finding` objects with: `location` (which lesson's
area), `source` (the file it came from), `name` (label or line), `program`
(the path being run), `arguments`, `trigger` (e.g. "at login", "every 300 s",
"kept alive", "each new shell"), `runs_as` (user or root), `signature` (see
below), `flags` (list of short warnings), and `error` (if the item couldn't be
read).

### Signature check

`signing.py` runs `codesign` on the program and sorts the result into one of:
**apple**, **developer** (signed with a Developer ID; record the team name),
**adhoc** (signed with no identity), **unsigned**, **missing** (the program
file doesn't exist), or **not-a-binary** (a script). As in portprobe's `probe`
parameter, the function that runs the command can be passed in, so tests
replace it with a fake and never call the real `codesign`.

### Flags (suspicious traits)

Each check adds flags where they apply. A starting set:

- program in `/tmp`, `/private/tmp`, `/Users/Shared`, or a hidden folder
- program missing, unsigned or ad-hoc signed
- runs an interpreter with inline code (`bash -c`, `python -c`, `osascript -e`)
- plist that can't be parsed (malformed files are suspicious in themselves)
- label that doesn't match the file name, or that imitates Apple (`com.apple.*`
  outside `/System`)
- shell lines that download and run (`curl … | sh`), decode
  (`base64 -d`/`--decode`), background a process (`nohup`, a trailing `&`), or
  redefine common commands (`alias sudo=`, `alias ls=`)

The builder may add to this list. Flags are hints, not verdicts. The report
says so.

### Command line

```
python3 pershunt.py                  # all checks, explain mode, /System skipped
python3 pershunt.py --brief          # hide the explanations
python3 pershunt.py --include-system # also scan /System/Library/Launch*
python3 pershunt.py --only launchd   # run one check (launchd|shell|cron|btm)
python3 pershunt.py --json           # machine-readable output
python3 pershunt.py --save-snapshot FILE   # lesson 6
python3 pershunt.py --diff FILE            # lesson 6: show added/removed/changed
```

### Running with and without sudo

- As the normal user, every check runs. Where a location can't be read
  (BTM database, other users' crontabs), the report says
  "skipped: run with sudo to include this", rather than failing.
- Under `sudo`, `~` must still mean the user's home, not root's. Use the
  `SUDO_USER` environment variable to find the real user and their home folder.

## Testing

- `unittest`, `python3 -m unittest -v`, the same as portprobe.
- Tests build fake LaunchAgents folders, shell files and crontab text in
  temporary directories, including a binary plist and a malformed plist. They
  never read or change the real system.
- Commands (`codesign`, `crontab -l`, `sfltool`, `launchctl`) are always called
  through a function that tests can swap out.
- Each lesson ends with a real run: plant the test item, run `pershunt`,
  confirm it's found and flagged, run cleanup, and confirm it's gone.

## Left to the builder

- Exact report formatting and column layout.
- The exact wording of each section's explanation (keep it short and
  accurate).
- How to parse `sfltool dumpbtm` output, which is unstructured text that
  changes between macOS versions. Parse best-effort and keep the raw entry if
  parsing fails.
- Whether `pershunt` also shows if each launchd item is currently loaded
  (via `launchctl print`), as long as it stays read-only.
- Plan breakdown and commit size. Roughly one plan per lesson is expected.
