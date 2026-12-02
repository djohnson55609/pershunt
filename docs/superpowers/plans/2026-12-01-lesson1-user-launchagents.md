# Lesson 1 (User LaunchAgents) + Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the hands-on Lesson 1 guide and the first working version of `pershunt`. It finds, explains and flags every item in `~/Library/LaunchAgents`, and is proven against a harmless test agent the user plants.

**Architecture:** Flat modules at the repo root, like portprobe. `finding.py` holds the shared records, `plists.py` loads plists safely, `signing.py` classifies code signatures through a swappable command runner, `check_launchd.py` turns plists into findings with flags, `report.py` renders text/JSON, and `pershunt.py` is the command line. Lab shell scripts plant and remove marked test items.

**Tech Stack:** Apple system Python 3.9.6, standard library only (`plistlib`, `subprocess`, `dataclasses`, `argparse`, `json`, `pwd`), `unittest`, bash.

**Spec:** `docs/superpowers/specs/2026-12-01-pershunt-design.md`

## Global Constraints

- Python 3.9.6 standard library only: no `match`, no `X | Y` type hints (use `typing.Optional`/`List`), no third-party packages.
- `pershunt` only reads. It never writes, loads or unloads anything. Only `lab/*.sh` changes the system, and only marked items.
- Test item marker: label prefix `com.pershunt.lab.`. The only action is appending a timestamp to `~/pershunt-lab/proof.log`.
- Never touch `/System`, never suggest disabling SIP.
- Tests never read or change the real system. They use temp dirs, and the `codesign` runner is always faked.
- Tests: `unittest`, run with `python3 -m unittest -v` from the repo root.
- Never use the user's real hostname, username or addresses as sample data in tests, README or lessons. Use `/Users/alice` style placeholders.
- Working style: show each test file and implementation file in full in chat before writing it, tests first, and explain the choices in plain language.
- Git identity is already set globally to the user's GitHub noreply address. Don't set it per repo. Commit messages end with the `Co-Authored-By` line.

## Review Focus

1. **Binary plists.** Many apps write binary, not XML. They must parse the same as XML (test in Task 2).
2. **Broken or odd plists.** Malformed XML, or a root that's an array instead of a dict, must produce a finding with an error and an `unreadable plist` flag, and the scan must continue to the next file (Tasks 2 and 4).
3. **Junk in the folder.** `.DS_Store`, subfolders and non-`.plist` files in LaunchAgents must be ignored without errors (Task 4).
4. **Wrong types inside a plist.** `ProgramArguments` given as a string, or holding non-strings, must not crash. Treat a string as a one-item list and convert items with `str()` (Task 4).
5. **`codesign` fails or hangs.** If the runner raises `OSError` or `subprocess.TimeoutExpired`, the signature is `unknown` and the scan continues (Task 3). `unknown` is a category the plan adds to the spec's list.

---

### Task 1: Repo skeleton and Lesson 1 guide

**Files:**
- Create: `.gitignore` (`__pycache__/`, `.superpowers/`), `tests/__init__.py` (empty), `README.md` (stub: one-paragraph purpose, "Status: Lesson 1 in progress", run command `python3 pershunt.py`, test command `python3 -m unittest -v`, a "Later ideas" list: kernel/system extensions, configuration profiles, authorization plugins, browser extensions, TCC)
- Create: `lessons/01-user-launchagents.md`

The lesson guide covers, in order (keep each section short, and explain every command):
1. **What it is:** launchd is macOS's PID 1 (≈ systemd). A LaunchAgent is a plist describing a job that runs as the logged-in user in their GUI session. User agents live in `~/Library/LaunchAgents` and need no admin.
2. **Equivalents:** HKCU `Run` key / per-user scheduled task on Windows, a `systemctl --user` unit on Linux.
3. **Anatomy of a plist:** `Label`, `Program` vs `ProgramArguments`, `RunAtLoad`, `KeepAlive`, `StartInterval`, `StartCalendarInterval`, `WatchPaths`, `Disabled`. XML vs binary formats.
4. **Lab, by hand:**
   - `mkdir -p ~/pershunt-lab`
   - Write `~/Library/LaunchAgents/com.pershunt.lab.hello.plist` with a text editor (`nano`). `Label` `com.pershunt.lab.hello`, `ProgramArguments` `["/bin/sh", "-c", "date >> /Users/<you>/pershunt-lab/proof.log"]` (an absolute path is needed: launchd doesn't expand `~` or `$HOME`), and `RunAtLoad` true. Show the full XML.
   - `plutil -lint` it, then `plutil -p` it.
   - Load it: `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.pershunt.lab.hello.plist`, then `cat ~/pershunt-lab/proof.log` to see that it fired.
   - Inspect: `launchctl print gui/$(id -u)/com.pershunt.lab.hello`, `launchctl list | grep pershunt`.
   - Point out the "Background Items Added" notification and System Settings → General → Login Items & Extensions as macOS's built-in defense.
   - Persistence proof: log out and back in, and see a new line in `proof.log`.
   - Signing: `codesign -dv --verbose=2 /bin/sh`. Explain the Authority chain and what unsigned and ad-hoc look like.
   - Convert to binary with `plutil -convert binary1`, then try `cat` vs `plutil -p` (why attackers and apps use binary).
   - Remove: `launchctl bootout gui/$(id -u)/com.pershunt.lab.hello`, then `rm` the plist.
5. **Attacker view:** why a plist in a user folder is attractive (no admin needed, survives reboot), common disguises (`com.apple.*` labels, programs in hidden folders or `/Users/Shared`, `bash -c` one-liners).
6. **Check yourself:** 4–5 questions (e.g. "What's the difference between `RunAtLoad` and `KeepAlive`?").

- [ ] **Step 1:** `git init` in `~/Projects/pershunt` (the folder exists, holding `docs/`). Create the files above.
- [ ] **Step 2:** Verify: `python3 -m unittest -v` runs 0 tests with no errors, and `git status` shows the new files.
- [ ] **Step 3:** Commit: `git add -A && git commit -m "chore: repo skeleton, design, Lesson 1 guide"`
- [ ] **Step 4: PAUSE. The user does the hands-on lab** from the guide, typing every command themselves. Fix the guide where reality differs, and commit any fixes. Don't start Task 2 until the user is done and their test agent has been removed.

---

### Task 2: Shared records and safe plist loading

**Files:**
- Create: `finding.py`, `plists.py`
- Test: `tests/test_finding.py`, `tests/test_plists.py`

**Interfaces:**
- Produces:
  - `finding.Finding` dataclass: `location: str`, `source: str`, `name: str`, `program: Optional[str] = None`, `arguments: List[str] = []`, `trigger: str = ""`, `runs_as: str = "user"`, `signature: str = ""`, `signer: str = ""`, `flags: List[str] = []`, `error: str = ""` (use `field(default_factory=list)` for lists). Method `to_dict() -> dict` (plain `dataclasses.asdict`).
  - `finding.Section` dataclass: `key: str`, `title: str`, `explanation: str`, `findings: List[Finding]`, `skipped: str = ""` (a non-empty value means "this check couldn't run", with the reason). Method `to_dict() -> dict`.
  - `plists.PlistError(Exception)` and `plists.load_plist(path: str) -> dict`. Raises `PlistError` with a short message for an unreadable file, malformed content, or a root that isn't a dict.

- [ ] **Step 1: Write failing tests**
  - `test_finding.py`: `test_defaults_are_independent` (two Findings' `flags` lists are not the same object), `test_to_dict_round_trip` (`to_dict()["name"] == "x"` and `["flags"] == []`), `test_section_to_dict_includes_findings` (nested finding dict present).
  - `test_plists.py` (write fixtures with `plistlib.dump` into `tempfile.TemporaryDirectory`): `test_loads_xml` (`{"Label": "a"}` back), `test_loads_binary` (`fmt=plistlib.FMT_BINARY`, same dict back), `test_malformed_raises` (file `b"<plist><dict>"` → `PlistError`), `test_array_root_raises` (`["a"]` → `PlistError`, message contains `"not a dictionary"`), `test_missing_file_raises` (→ `PlistError`).
- [ ] **Step 2:** `python3 -m unittest tests.test_finding tests.test_plists -v`. Expected: errors because the modules don't exist yet.
- [ ] **Step 3:** Implement both modules. `load_plist` opens in binary mode and uses `plistlib.load`, which detects XML vs binary. Catch `OSError`, `plistlib.InvalidFileException`, `ValueError` and `xml.parsers.expat.ExpatError`, and re-raise as `PlistError`.
- [ ] **Step 4:** Same command. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: Finding/Section records and safe plist loading`

---

### Task 3: Code-signature check

**Files:**
- Create: `signing.py`
- Test: `tests/test_signing.py`

**Interfaces:**
- Produces:
  - `signing.Runner = Callable[[List[str]], Tuple[int, str]]`. It takes argv and returns `(returncode, stdout+stderr text)`.
  - `signing.run_command(args: List[str]) -> Tuple[int, str]`: `subprocess.run(..., capture_output=True, text=True, timeout=10)`, combining stdout and stderr.
  - `signing.check_signature(path: Optional[str], runner: Runner = run_command) -> Tuple[str, str]`: returns `(category, signer)`. Categories (module constants): `APPLE="apple"`, `DEVELOPER="developer"`, `ADHOC="adhoc"`, `UNSIGNED="unsigned"`, `MISSING="missing"`, `SCRIPT="not-a-binary"`, `UNKNOWN="unknown"`.

Decision order (an algorithm the tests alone don't fully pin):
1. `path` is None or `not os.path.isfile(path)` → `(MISSING, "")`.
2. The file's first two bytes are `b"#!"` → `(SCRIPT, "")`.
3. `runner(["codesign", "-dv", "--verbose=2", path])`. If it raises `OSError` or `subprocess.TimeoutExpired` → `(UNKNOWN, "")`.
4. Output contains `"not signed at all"` → `(UNSIGNED, "")`.
5. Output contains `"Signature=adhoc"` → `(ADHOC, "")`.
6. The first `Authority=` line's value is `"Software Signing"` → `(APPLE, "Software Signing")`.
7. Any other first `Authority=` value → `(DEVELOPER, that value)` (e.g. `"Developer ID Application: Example Corp (ABCDE12345)"`).
8. Otherwise → `(UNKNOWN, "")`.

- [ ] **Step 1: Write failing tests.** Use real temp files for steps 1–2, and a fake runner returning canned text for the rest. Copy this real `/bin/sh` output for the Apple case:
  `"Identifier=com.apple.sh\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=not set\n"`.
  Tests: `test_none_is_missing`, `test_nonexistent_is_missing`, `test_shebang_is_script` (and the runner is never called: the fake records calls), `test_apple`, `test_developer_id` (signer equals the full Developer ID string), `test_adhoc` (`"Signature=adhoc\n"`), `test_unsigned` (`(1, "/x: code object is not signed at all\n")`), `test_runner_oserror_is_unknown`, `test_runner_timeout_is_unknown`, `test_no_authority_is_unknown`.
- [ ] **Step 2:** `python3 -m unittest tests.test_signing -v`. Expected: errors.
- [ ] **Step 3:** Implement as specified above.
- [ ] **Step 4:** Same command. Expected: all pass. Then, as a manual sanity check, `python3 -c "import signing; print(signing.check_signature('/bin/sh'))"` prints `('apple', 'Software Signing')`.
- [ ] **Step 5:** Commit: `feat: classify code signatures via codesign`

---

### Task 4: LaunchAgents check

**Files:**
- Create: `check_launchd.py`
- Test: `tests/test_check_launchd.py`

**Interfaces:**
- Consumes: `Finding`, `Section` (Task 2), `load_plist`, `PlistError` (Task 2), `check_signature`, signature constants (Task 3).
- Produces:
  - Flag constants (exact strings): `FLAG_TEMP_DIR="program in temporary or shared folder"`, `FLAG_HIDDEN_DIR="program in hidden folder"`, `FLAG_MISSING="program missing"`, `FLAG_UNSIGNED="unsigned program"`, `FLAG_ADHOC="ad-hoc signed program"`, `FLAG_INLINE="runs inline code"`, `FLAG_LABEL_MISMATCH="label does not match file name"`, `FLAG_APPLE_LABEL="imitates an Apple label"`, `FLAG_NO_PROGRAM="no program specified"`, `FLAG_UNREADABLE="unreadable plist"`.
  - `program_and_args(plist: dict) -> Tuple[Optional[str], List[str]]`: if `Program` is present, program = `Program` and args = `ProgramArguments[1:]`. Otherwise program = `ProgramArguments[0]` and args = the rest. A string `ProgramArguments` becomes a one-item list, and items go through `str()`.
  - `describe_trigger(plist: dict) -> str`: comma-joined parts in this order: `Disabled` true → `"disabled"`; `RunAtLoad` → `"at load (login)"`; `KeepAlive` true or a dict → `"kept alive"`; `StartInterval` N → `"every N s"`; `StartCalendarInterval` → `"on a schedule"`; `WatchPaths` → `"when watched paths change"`; `QueueDirectories` → `"when a queue folder fills"`; `Sockets` → `"on network connection"`. No parts → `"on demand only"`.
  - `scan_launch_dir(directory: str, location: str, runs_as: str, signer: Callable = check_signature) -> List[Finding]`: regular files ending `.plist` only, sorted by name. A missing directory → `[]`. Unreadable plist → `Finding(name=<filename>, error=<message>, flags=[FLAG_UNREADABLE])`.
  - `user_agents_section(home: str, signer: Callable = check_signature) -> Section`: key `"user-launchagents"`, title `"User LaunchAgents"`, explanation 2–4 sentences: what it is, when it runs (at login, as you, no admin needed), and Windows ≈ HKCU Run key, Linux ≈ systemd `--user` unit. Scans `<home>/Library/LaunchAgents` with `runs_as="user"`. (Lesson 2 adds the system sections next to it.)

Flag rules: temp prefixes are `/tmp/`, `/private/tmp/`, `/var/tmp/`, `/private/var/tmp/`, `/Users/Shared/`. Hidden = any path component other than the last starting with `.`. Inline = program basename in `{sh, bash, zsh, dash, ksh, python, python3, perl, ruby, osascript}` and any argument equal to `-c` or `-e`. Label mismatch = filename ≠ `Label + ".plist"`. Apple label = `Label` starts with `com.apple.`. Signature flags come from the category: `missing` → FLAG_MISSING, `unsigned` → FLAG_UNSIGNED, `adhoc` → FLAG_ADHOC.

- [ ] **Step 1: Write failing tests.** Build fixture plists in a temp dir, and use a fake signer returning a fixed category per path (default `("apple", "Software Signing")`).
  - `test_program_and_args_from_program_arguments`, `test_program_key_wins`, `test_string_program_arguments` (→ `("/bin/x", [])`), `test_no_program` (→ `(None, [])`)
  - `test_trigger_run_at_load_and_interval` (→ `"at load (login), every 300 s"`), `test_trigger_on_demand`, `test_trigger_disabled_first`
  - `test_missing_dir_returns_empty`, `test_ignores_non_plist_and_subdirs` (`.DS_Store`, `notes.txt`, a subfolder named `x.plist` → 0 findings)
  - `test_basic_finding_fields` (name, source, program, arguments, trigger, runs_as, signature, signer filled in, no flags)
  - `test_binary_plist_scanned`
  - `test_unreadable_plist_continues` (one malformed plus one good → 2 findings, the first with `error` and `[FLAG_UNREADABLE]`)
  - One test per flag: `test_flag_temp_dir`, `test_flag_hidden_dir` (`/Users/alice/.cache/x`), `test_flag_inline_code` (`/bin/sh -c ...`), `test_flag_label_mismatch`, `test_flag_apple_label`, `test_flag_no_program`, `test_flag_missing`, `test_flag_unsigned`, `test_flag_adhoc`
  - `test_results_sorted_by_filename`
  - `test_user_agents_section` (key, title, explanation non-empty and contains `"Run"` and `"systemd"`, scans `<home>/Library/LaunchAgents`)
- [ ] **Step 2:** `python3 -m unittest tests.test_check_launchd -v`. Expected: errors.
- [ ] **Step 3:** Implement as specified above.
- [ ] **Step 4:** Same command, then the full suite `python3 -m unittest -v`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: scan user LaunchAgents with flags`

---

### Task 5: Report rendering

**Files:**
- Create: `report.py`
- Test: `tests/test_report.py`

**Interfaces:**
- Consumes: `Section`, `Finding` (Task 2).
- Produces: `format_text(sections: List[Section], brief: bool = False) -> str` and `to_json(sections: List[Section]) -> str` (`json.dumps({"sections": [s.to_dict() ...]}, indent=2)`).

Text layout is the builder's call, within these rules: one heading per section showing the title. The explanation is shown under it unless `brief`. A `skipped` section shows `"skipped: <reason>"` instead of findings. An empty section shows `"No items found."`. Each finding shows its name, source, program plus arguments (quote any argument containing a space with `shlex.quote`), trigger, runs as, signature (and signer if set), each flag on its own line prefixed `"! "`, and `"error: <msg>"` if set. The last line is the summary `"<N> items, <M> flagged. Flags are hints, not verdicts."`

- [ ] **Step 1: Write failing tests:** `test_heading_and_explanation`, `test_brief_hides_explanation`, `test_empty_section_message`, `test_skipped_section`, `test_finding_fields_shown` (name, program, `"-c"`, trigger, `"apple"`), `test_flags_prefixed` (`"! runs inline code"` in output), `test_error_shown`, `test_summary_counts` (3 findings, 2 with flags → `"3 items, 2 flagged."`), `test_json_round_trip` (`json.loads` → `sections[0]["findings"][0]["name"]`).
- [ ] **Step 2:** `python3 -m unittest tests.test_report -v`. Expected: errors.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Same command. Expected: pass.
- [ ] **Step 5:** Commit: `feat: text and JSON report`

---

### Task 6: Command line

**Files:**
- Create: `pershunt.py`
- Test: `tests/test_cli.py`

**Interfaces:**
- Consumes: `user_agents_section` (Task 4), `format_text`, `to_json` (Task 5), `check_signature` (Task 3).
- Produces:
  - `real_home(environ: Mapping[str, str] = os.environ, euid: Optional[int] = None, getpwnam: Callable = pwd.getpwnam) -> str`: if the effective uid (default `os.geteuid()`) is 0 and `SUDO_USER` is set, return `getpwnam(SUDO_USER).pw_dir`. Otherwise `os.path.expanduser("~")`.
  - `CHECKS: Dict[str, Callable[[str, Callable], List[Section]]]`, for now `{"launchd": lambda home, signer: [user_agents_section(home, signer)]}`. Later lessons add entries.
  - `main(argv: Optional[List[str]] = None, home: Optional[str] = None, signer: Callable = check_signature) -> int`: flags `--brief`, `--json`, `--only {keys of CHECKS}`. Prints the report to stdout and returns 0. (`--include-system`, `--save-snapshot` and `--diff` come in later lessons. Don't add them yet.)

- [ ] **Step 1: Write failing tests** (temp home with a fake LaunchAgents folder, fake signer, capture stdout with `contextlib.redirect_stdout`): `test_real_home_normal_user`, `test_real_home_under_sudo` (euid 0, `SUDO_USER=alice`, fake getpwnam → `/Users/alice`), `test_real_home_root_without_sudo_user`, `test_main_default_prints_report` (label and explanation in output, returns 0), `test_main_brief`, `test_main_json` (valid JSON), `test_main_only_launchd`, `test_main_bad_only_exits` (`SystemExit` with code 2).
- [ ] **Step 2:** `python3 -m unittest tests.test_cli -v`. Expected: errors.
- [ ] **Step 3:** Implement. `if __name__ == "__main__": sys.exit(main())`.
- [ ] **Step 4:** Full suite passes. Then `python3 pershunt.py` on the real Mac prints the User LaunchAgents section with `"No items found."` (the Mac has none) and the summary `"0 items, 0 flagged."`.
- [ ] **Step 5:** Commit: `feat: pershunt command line`

---

### Task 7: Lab scripts, real-run proof, README

**Files:**
- Create: `lab/plant_user_agent.sh`, `lab/cleanup.sh` (both `#!/bin/bash`, `set -euo pipefail`, executable)
- Modify: `README.md`

`plant_user_agent.sh` (built from the commands the user typed in Task 1's lab): `mkdir -p "$HOME/pershunt-lab"`, write `$HOME/Library/LaunchAgents/com.pershunt.lab.hello.plist` (`Label` `com.pershunt.lab.hello`, `ProgramArguments` `/bin/sh -c "date >> $HOME/pershunt-lab/proof.log"` with `$HOME` expanded at write time, `RunAtLoad` true), `plutil -lint` it, `launchctl bootstrap gui/$(id -u) <plist>`, and print what was planted. Refuse to run as root.

`cleanup.sh`: for each `$HOME/Library/LaunchAgents/com.pershunt.lab.*.plist`, run `launchctl bootout gui/$(id -u) <plist>` (ignore failure if it isn't loaded), `rm` it, and print `removed <path>`. Then remove `$HOME/pershunt-lab`. If nothing matched, print `nothing to clean up`. Never touch any file without the `com.pershunt.lab.` prefix. Refuse to run as root (later lessons extend it for system items run with sudo).

- [ ] **Step 1:** `bash -n` both scripts. Expected: no output.
- [ ] **Step 2: Real run (the user watches).** Run `lab/plant_user_agent.sh`. Expected: `~/pershunt-lab/proof.log` has one line.
- [ ] **Step 3:** `python3 pershunt.py`. Expected: one finding `com.pershunt.lab.hello`, program `/bin/sh`, signature `apple`, trigger `at load (login)`, flag `! runs inline code`, and summary `1 items, 1 flagged.` Also `python3 pershunt.py --json` is valid JSON.
- [ ] **Step 4:** `lab/cleanup.sh`, then `python3 pershunt.py`. Expected: `removed …`, then `No items found.` and `launchctl list | grep pershunt` prints nothing.
- [ ] **Step 5:** Update the README with usage (`--brief`, `--json`, `--only`), what Lesson 1 covers, the lab scripts and their safety rules (marker prefix, harmless action, cleanup), and the status "Lesson 1 done". Sample output uses placeholder paths (`/Users/alice`).
- [ ] **Step 6:** Full suite passes. Commit: `feat: Lesson 1 lab scripts, README`
