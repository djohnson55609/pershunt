# Lesson 2 (System LaunchAgents and LaunchDaemons) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend the Lesson 1 tool to the system-wide launchd locations — agents that run as each user, and daemons that run as root — add a privilege-escalation check (a root daemon whose file a non-root user can edit), and an opt-in scan of Apple's `/System` items.

**Architecture:** Reuse the Lesson 1 modules. One new module, `permissions.py`, decides whether a non-root user can modify a file. `check_launchd.py` gains section builders for the three new locations plus the `/System` pair, a `UserName`-aware `runs_as`, a suppress-labels switch for `/System`, and the new flag. `pershunt.py` gains `--include-system` and threads it through the check registry.

**Tech Stack:** Apple system Python 3.9.6, standard library only, `unittest`, bash. macOS 15 Intel.

**Spec:** `docs/superpowers/specs/2026-12-01-pershunt-design.md`

## Global Constraints

- Python 3.9.6 standard library only: no `match`, no `X | Y` hints. Standard library only.
- `pershunt` only reads. Only `lab/*.sh` changes the system, and only `com.pershunt.lab.*` items.
- Test item marker: label prefix `com.pershunt.lab.`.
- Never touch `/System`; never suggest disabling SIP. `--include-system` only *reads* `/System`.
- `sudo` steps are run by the user, who types their own password. Claude never enters a password.
- Tests never read or change the real system: temp dirs, and the signer, the stat function and the writable check are all injectable fakes.
- Tests: `unittest`, `python3 -m unittest -v` from the repo root.
- Sample data uses placeholder paths (`/Users/alice`), never the user's real name or host.
- Show each test and implementation file in full in chat, tests first, and explain the choices.
- Git identity is already set globally. Commit messages end with the `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>` line.

## Review Focus

1. **`/System` label suppression must be scoped.** Suppressing the two label flags for `/System` must not suppress the other flags (temp dir, unsigned, inline), and must not leak into `/Library` sections. (Task 3: `test_system_library_suppresses_only_label_flags`, `test_library_still_flags_labels`.)
2. **`UserName` of an unexpected type must not crash.** A daemon with `UserName` as a number, or absent, must still yield a string `runs_as`. (Task 3: `test_username_overrides_runs_as`, `test_username_non_string`, `test_daemon_defaults_to_root`.)
3. **The writable check on an odd file must not crash and must not false-positive.** A missing/unstattable file, a `None` or relative program, and a root-owned 0644 file all mean "not writable by non-root". (Task 2: full table. Task 3: `test_writable_flag_only_when_root`, `test_no_writable_flag_for_safe_daemon`.)
4. **A real Apple plist shape must not crash `/System` scanning.** Many use `Program` not `ProgramArguments`, or only `Sockets`/`MachServices` with no program at all. (Task 3: `test_program_key_only`, `test_no_program_no_crash`; Task 4 real run over `/System`.)
5. **`--only` and `--include-system` compose.** `--only launchd --include-system` must include the `/System` sections; `--include-system` off must exclude them. (Task 4: `test_include_system_adds_sections`, `test_default_excludes_system`.)

---

### Task 1: Lesson 2 guide + hand lab (PAUSE)

**Files:**
- Create: `lessons/02-system-launchd.md`

The guide covers, in order (short sections, every command explained):
1. **The three system locations**, contrasted with Lesson 1's user agents:
   - `/Library/LaunchAgents` — admin-installed, but run **as each user** at login. Windows ≈ HKLM Run key.
   - `/Library/LaunchDaemons` — run **as root at boot**, before login, unless the plist's `UserName` key says otherwise. Windows ≈ a service; Linux ≈ a systemd system unit.
   - `/System/Library/Launch*` — Apple's own, **SIP-protected** (read-only even to root). Explain SIP and why these are low-risk, and that `pershunt --include-system` reads but never writes them.
   - A table: macOS ↔ Windows ↔ Linux for each.
2. **Ownership and why it matters.** `ls -le` on `/Library/LaunchDaemons`: root:wheel, 0755. The rule a defender checks: *a program that runs as root must be writable only by root* — including its plist. If a normal user can edit either, they can run code as root.
3. **Lab, by hand** (this needs `sudo`, which you type yourself; everything is harmless and removed at the end):
   - `whoami` logger: create `~/pershunt-lab/rootjob.sh` that runs
     `echo "$(date): I am $(whoami)" >> ~/pershunt-lab/proof.log`. Make it executable.
   - With `sudo`, write `/Library/LaunchDaemons/com.pershunt.lab.rootd.plist` (full XML shown) with `Label` `com.pershunt.lab.rootd`, `ProgramArguments` `/bin/sh <abs path>/rootjob.sh`, `RunAtLoad` true. `sudo plutil -lint` it.
   - `sudo launchctl bootstrap system <plist>`, then `cat ~/pershunt-lab/proof.log`: the line says **root**. A daemon runs as root.
   - **The misconfiguration, seen as a defender:** the plist is root-owned, but `rootjob.sh` sits in your home folder and is yours to edit. Edit the message in `rootjob.sh`, `sudo launchctl kickstart -k system/com.pershunt.lab.rootd`, and read the log: *your* edit ran **as root**. This is why "a root daemon must not run a user-writable file" is a rule, and the next task teaches `pershunt` to flag exactly it. Then fix it the right way (move the script to a root-owned location, or correct ownership) and note the difference.
   - Inspect: `sudo launchctl print system/com.pershunt.lab.rootd`.
   - Remove: `sudo launchctl bootout system/com.pershunt.lab.rootd`, `sudo rm <plist>`, and clean `~/pershunt-lab`.
4. **Two experiments** (settle the Lesson 1 open questions; user agents, no `sudo`):
   - **PATH search:** a user agent with `ProgramArguments` `["true"]` (bare name). Load it; does `launchctl print` resolve it or error? Record the answer in the guide.
   - **Symlinked plist:** put a plist in `~/pershunt-lab` and symlink it into `~/Library/LaunchAgents`. Does `launchctl bootstrap` load it? Record the answer.
5. **Check yourself:** 5 questions (UserName; why `/System` is low-risk; the privesc rule; user-agent vs daemon; what the two experiments showed).

- [ ] **Step 1:** Write the guide.
- [ ] **Step 2:** Commit: `docs: Lesson 2 guide (system launchd) + experiments`
- [ ] **Step 3: PAUSE.** The user does the hand lab with their own `sudo`, answers the two experiments, and reports back. Fold the experiment answers into the guide (and into `_path_flags` / the "later ideas" list if symlinked plists behave in a way the tool should match), commit any fixes, and only then start Task 2.

---

### Task 2: `permissions.py` — writable by a non-root user

**Files:**
- Create: `permissions.py`
- Test: `tests/test_permissions.py`

**Interfaces:**
- Produces: `permissions.writable_by_non_root(path: str, stat_fn: Callable = os.stat) -> bool`.
  True when some non-root user could modify the file at `path`:
  owner is not uid 0; **or** group-writable with a non-root group; **or** world-writable.
  A file that can't be stat'd returns False (can't read it ≠ it's exposed).
  `stat_fn` defaults to `os.stat` (follows symlinks to the real file); tests inject a fake.

- [ ] **Step 1: Write failing tests.** Fake stat objects via a small helper returning an object with `st_uid`, `st_gid`, `st_mode` (use `os.stat_result` or a `SimpleNamespace`). Table:
  - `test_root_owned_0644_is_safe` (uid0 gid0 0o644 → False)
  - `test_root_owned_0755_is_safe` (uid0 gid0 0o755 → False)
  - `test_non_root_owner_is_writable` (uid501 gid0 0o644 → True)
  - `test_world_writable_is_writable` (uid0 gid0 0o646 → True)
  - `test_group_writable_non_root_group_is_writable` (uid0 gid80 0o664 → True)
  - `test_group_writable_root_group_is_safe` (uid0 gid0 0o664 → False)
  - `test_unstattable_is_false` (stat_fn raises `FileNotFoundError` → False; also `PermissionError` → False)
- [ ] **Step 2:** `python3 -m unittest tests.test_permissions -v`. Expected: errors (no module).
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Same command. Expected: pass. Then a real sanity check: `python3 -c "import permissions; print(permissions.writable_by_non_root('/Library/LaunchDaemons'))"` prints `False`.
- [ ] **Step 5:** Commit: `feat: writable-by-non-root permission check`

---

### Task 3: `check_launchd.py` — system sections, UserName, labels switch, writable flag

**Files:**
- Modify: `check_launchd.py`
- Test: `tests/test_check_launchd.py` (add cases)

**Interfaces:**
- Consumes: `writable_by_non_root` (Task 2).
- Produces:
  - New flag constant: `FLAG_WRITABLE_NONROOT = "runs as root but file is writable by a non-root user"`.
  - `_finding_from_plist(...)` gains two keyword params: `check_labels: bool = True` (when False, skip `FLAG_LABEL_MISMATCH` and `FLAG_APPLE_LABEL`) and `writable: Callable = writable_by_non_root`.
    - `runs_as`: start from the passed value; if the plist has a `UserName` key, use `str(plist["UserName"])`.
    - After `runs_as` is known, if it == `"root"`, apply `writable` to the plist `path` and, when the program is an absolute existing file, to the program; if either is writable by a non-root user, add `FLAG_WRITABLE_NONROOT`.
  - `scan_launch_dir(...)` gains the same `check_labels` and `writable` keyword params and threads them to `_finding_from_plist` (the unreadable-plist branch is unchanged).
  - `_launch_section(key, title, explanation, directory, runs_as, signer, check_labels=True) -> Section` — factor the Lesson 1 `user_agents_section` body into this helper (missing dir → empty; OSError → `skipped`). `user_agents_section` now calls it. Behavior for user agents is unchanged (regression check: all Lesson 1 tests still pass).
  - `system_agents_section(signer)` → `/Library/LaunchAgents`, key `system-launchagents`, runs_as `"user"`.
  - `system_daemons_section(signer)` → `/Library/LaunchDaemons`, key `system-launchdaemons`, runs_as `"root"`.
  - `system_library_agents_section(signer)` and `system_library_daemons_section(signer)` → the `/System/Library/...` pair, `check_labels=False`, keys `system-library-launchagents` / `system-library-launchdaemons`.
  - `launchd_sections(home, signer, include_system: bool = False) -> List[Section]`: user agents, system agents, system daemons, then — only if `include_system` — the two `/System` sections.
  - Explanations: one 2–4 sentence string per section, each naming the Windows and Linux equivalent (daemons: "runs as root at boot unless UserName says otherwise; Windows: a service; Linux: a systemd system unit").

- [ ] **Step 1: Write failing tests.** Reuse the fake signer; add a fake `writable` (a set of paths it returns True for). Build daemon fixtures in a temp dir.
  - `test_daemon_defaults_to_root` (no UserName → runs_as "root")
  - `test_username_overrides_runs_as` (`UserName="_spotlight"` → runs_as "_spotlight", no writable flag because not root)
  - `test_username_non_string` (`UserName=0` → runs_as "0", no crash)
  - `test_writable_flag_when_root_and_plist_writable` (root daemon, fake writable True for the plist → flag present)
  - `test_writable_flag_when_root_and_program_writable` (writable True for the program path only → flag present)
  - `test_no_writable_flag_for_safe_daemon` (writable False everywhere → no flag)
  - `test_writable_flag_only_when_root` (UserName makes it non-root, plist writable → no flag)
  - `test_writable_skips_relative_or_missing_program` (program `python3` / a nonexistent abs path → writable called on the plist only, no crash)
  - `test_system_library_suppresses_only_label_flags` (a `/System`-style file with a mismatched Apple label AND a `/tmp` program → no label flags, but `FLAG_TEMP_DIR` present)
  - `test_library_still_flags_labels` (same file via `system_daemons_section`'s path, check_labels True → label flags present)
  - `test_program_key_only` (uses `Program`, no `ProgramArguments`)
  - `test_no_program_no_crash` (only `Sockets`/`MachServices` → `FLAG_NO_PROGRAM`, no writable flag)
  - `test_launchd_sections_default` (3 sections, keys as above, no `/System`)
  - `test_launchd_sections_include_system` (5 sections)
  - Section-identity tests for `system_agents_section` (runs_as "user") and `system_daemons_section` (runs_as "root", explanation mentions "root" and "service").
- [ ] **Step 2:** `python3 -m unittest tests.test_check_launchd -v`. Expected: new tests error/fail.
- [ ] **Step 3:** Implement. Keep Lesson 1 behavior intact (run the whole file's tests).
- [ ] **Step 4:** `python3 -m unittest -v`. Expected: all pass (Lesson 1 included).
- [ ] **Step 5:** Commit: `feat: system launchd sections, UserName, writable-root flag`

---

### Task 4: CLI — `--include-system`, wire up `launchd_sections`

**Files:**
- Modify: `pershunt.py`
- Test: `tests/test_cli.py` (add cases)

**Interfaces:**
- Consumes: `launchd_sections` (Task 3).
- Produces:
  - `CHECKS` value signature becomes `Callable[[str, Callable, bool], List[Section]]` (adds `include_system`). The `"launchd"` entry calls `launchd_sections(home, signer, include_system)`.
  - `build_parser()` adds `--include-system` (`action="store_true"`, help: "also scan Apple's items under /System (read-only)").
  - `main(...)` passes `args.include_system` to each check.

- [ ] **Step 1: Write failing tests** (temp home as in Lesson 1; a fake signer; the `/Library` and `/System` dirs don't exist in the temp world, so those sections come back empty — that's fine, the test asserts on section keys, not findings):
  - `test_default_excludes_system` (section keys = the 3 non-System keys)
  - `test_include_system_adds_sections` (`--include-system` → 5 keys)
  - `test_only_launchd_include_system_composes` (`--only launchd --include-system` → 5 keys)
  - Update any Lesson 1 CLI test that counted sections.
- [ ] **Step 2:** `python3 -m unittest tests.test_cli -v`. Expected: fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `python3 -m unittest -v` (all pass). Then real runs on this Mac:
  - `python3 pershunt.py` → the 3 system sections appear, `/Library` ones "No items found.", no crash.
  - `python3 pershunt.py --include-system --brief` → ~850 `/System` items listed, exit 0, no traceback. `python3 pershunt.py --include-system --json | python3 -m json.tool >/dev/null` → valid JSON.
- [ ] **Step 5:** Commit: `feat: --include-system and system launchd wiring`

---

### Task 5: Lab scripts (sudo) + README

**Files:**
- Create: `lab/plant_system_daemon.sh`, `lab/cleanup_system.sh` (both `#!/bin/bash`, `set -euo pipefail`, executable)
- Modify: `README.md`

Both scripts **require root** (the opposite of the Lesson 1 scripts): if `id -u` ≠ 0, print "Run with sudo: this plants/removes a system daemon." and exit 1. Both derive the invoking user and home from `SUDO_USER` (`eval echo "~$SUDO_USER"`), and refuse if `SUDO_USER` is unset (run it via `sudo`, not as a root login).

`plant_system_daemon.sh` (a faithful replay of the guide's hand lab):
- `USER_HOME=$(eval echo "~$SUDO_USER")`; `LAB="$USER_HOME/pershunt-lab"`.
- Create `$LAB` and `$LAB/rootjob.sh` (the whoami logger), `chown "$SUDO_USER"` both, `chmod +x` the script — deliberately user-owned, so `pershunt` has something to flag, which the guide explains.
- Write `/Library/LaunchDaemons/com.pershunt.lab.rootd.plist` (root-owned, since we are root) running `/bin/sh "$LAB/rootjob.sh"`, `RunAtLoad` true.
- `plutil -lint`; `launchctl bootout system/com.pershunt.lab.rootd 2>/dev/null || true`; `launchctl bootstrap system <plist>`; print what was planted and the proof-log path.

`cleanup_system.sh`:
- For each `/Library/LaunchDaemons/com.pershunt.lab.*.plist` and `/Library/LaunchAgents/com.pershunt.lab.*.plist`: `launchctl bootout system/<label> 2>/dev/null || true`, `rm --` it, print `removed`.
- Also bootout any still-loaded `com.pershunt.lab.*` in the `system` domain found via `launchctl list` (handles a plist deleted by hand), mirroring the Lesson 1 user cleanup.
- Remove `$USER_HOME/pershunt-lab` if present. `nullglob`; never touch a path without the `com.pershunt.lab.` prefix; no `-r` on the plist globs.

- [ ] **Step 1:** `bash -n` both scripts. Expected: no output.
- [ ] **Step 2: PAUSE — the user runs the real test** (sudo needed, so the user drives it):
  - `sudo lab/plant_system_daemon.sh`, then `python3 pershunt.py --only launchd`. Expected: `com.pershunt.lab.rootd` under **System LaunchDaemons**, runs as **root**, flag `! runs as root but file is writable by a non-root user` (the program is user-owned), signature `apple` (it runs `/bin/sh`).
  - `sudo lab/cleanup_system.sh`, then `python3 pershunt.py --only launchd`. Expected: `No items found.` for the system sections, and `sudo launchctl print system/com.pershunt.lab.rootd` errors (not loaded).
  - Confirm the outputs with the user; fix the scripts and re-test if anything differs.
- [ ] **Step 3:** Update `README.md`: Lesson 2 marked done in the table; document `--include-system`; list the new flag and the new lab scripts (and that they need `sudo`, run by the user); refresh sample output if useful; add the two experiment answers as a short note.
- [ ] **Step 4:** `python3 -m unittest` (all pass). Commit: `feat: Lesson 2 lab scripts (sudo), README`

---

## Self-Review

- **Spec coverage:** Lesson 2 row of the design (system agents/daemons, `--include-system`, SIP note, by-hand-first) — Tasks 1, 3, 4. The writable-root flag is a Claude addition recorded in the design's "Proposed by Claude" spirit; it extends the flag list, which the design leaves open to the builder.
- **Step scan:** each code step has a signature or an exact behavior; bodies are left to the implementer. The two PAUSEs match Lesson 1's by-hand-first model and the sudo/password constraint.
- **Type consistency:** `launchd_sections(home, signer, include_system)` matches the new `CHECKS` signature and `main`'s call. `check_labels` / `writable` keyword params are threaded `scan_launch_dir` → `_finding_from_plist`. `FLAG_WRITABLE_NONROOT` named once.
- **Review Focus:** all five have owning tests listed above.
- **Proportion:** plan reuses Lesson 1 modules; the only new file is `permissions.py`. No transcribed bodies.
