# Lesson 6 (Snapshots and Diff) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn pershunt into a change detector: `--save-snapshot FILE` writes the current findings as a baseline, and `--diff FILE` reports what has been added, removed, or changed since — so re-running catches new persistence over time.

**Architecture:** A new `snapshot.py` serializes the sections a run produces (reusing `Section.to_dict`), loads a saved snapshot, and diffs two snapshots by a stable per-finding identity. `pershunt.py` gains `--save-snapshot` / `--diff` (mutually exclusive) that honor the existing `--only` / `--include-system` scoping. No model change.

**Tech Stack:** Apple system Python 3.9.6, standard library only (`json`), `unittest`. macOS 15 Intel.

**Spec:** `docs/superpowers/specs/2026-12-01-pershunt-design.md`

## Global Constraints

- Python 3.9.6 standard library only: no `match`, no `X | Y` hints. Standard library only.
- `pershunt` only reads the system; `--save-snapshot` writes exactly one file, the one the user names.
- Tests never read or change the real system: they build `Section`/`Finding` objects and temp files directly.
- Snapshot/diff honor `--only` and `--include-system`, so a scoped run (e.g. `--only launchd`) needs no `sudo` and never shells out to `sfltool`.
- Tests: `unittest`, `python3 -m unittest -v` from the repo root.
- Show each test and implementation file in full in chat, tests first, and explain the choices.
- Git identity is set globally. Commit messages end with `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

## Review Focus

1. **A missing / unreadable / wrong-format snapshot file is a clean error, not a traceback.** `--diff nonexistent.json`, malformed JSON, or a dict without `sections` prints a clear message and exits non-zero. (Task 2 `test_load_errors`; Task 3 `test_diff_missing_file_exits`.)
2. **Identity and change detection.** Added/removed by `(location, source, name)`; changed only when a compared field (program/arguments/trigger/runs_as/signature/signer/flags/detail/error) differs — not when only identity-equal findings are reordered. (Task 2 diff tests.)
3. **Flags/arguments compare by value, not order-of-object.** A snapshot round-trips through JSON (lists stay lists); comparison must handle that. (Task 2 `test_changed_flag_added`.)
4. **An empty or all-skipped run round-trips.** Saving and diffing when a section is skipped or has no findings must not crash and must report "no changes". (Task 2 `test_no_changes`, Task 3 real run.)
5. **Scoping is consistent between save and diff.** A baseline saved with `--only launchd` diffed with `--only launchd` compares like-for-like; the plan documents that mismatched scopes are the user's responsibility. (Task 3 `test_save_then_diff_scoped`.)

---

### Task 1: Lesson 6 guide + hand lab (PAUSE)

**Files:**
- Create: `lessons/06-snapshots.md`

The guide covers (short sections, every command explained):
1. **Why a baseline.** A single scan tells you what's there; a baseline plus a later scan tells you what *changed* — and change is the real signal for persistence (something new at startup you didn't install). This is the macOS analogue of Autoruns' "compare" or a Linux AIDE/Tripwire baseline.
2. **The idea of identity.** How pershunt decides two findings are "the same thing" across runs — `(location, source, name)` — and what counts as a *change* (the command it runs, its schedule, its signature, its flags). Call out the line-number caveat for shell/cron (inserting a line above a finding reads as removed+added).
3. **By hand first, with what you already have.** You don't need the new feature to see the concept: the existing `--json` already dumps findings. Scope to launchd so there's no `sudo`/password:
   - `python3 pershunt.py --only launchd --json > /tmp/before.json`
   - plant the Lesson 1 test agent: `lab/plant_user_agent.sh`
   - `python3 pershunt.py --only launchd --json > /tmp/after.json`
   - `diff /tmp/before.json /tmp/after.json` — see the raw JSON gain the new agent.
   - clean up: `lab/cleanup.sh`; `rm /tmp/before.json /tmp/after.json`
   Reading that raw `diff` is exactly the job the new `--diff` will do for you, in plain language.
4. **Check yourself:** 5 questions (why change matters more than presence; what makes two findings "the same"; what counts as a change; the line-number caveat; why a full baseline needs `sudo` but `--only launchd` doesn't).

- [ ] **Step 1:** Write the guide.
- [ ] **Step 2:** Commit: `docs: Lesson 6 guide (snapshots and diff)`
- [ ] **Step 3: PAUSE.** The user runs the by-hand `--json` + `diff` walkthrough, confirms the planted agent shows up in the raw diff and that cleanup restores it, and reports anything odd. Fix the guide if needed, commit, then start Task 2.

---

### Task 2: `snapshot.py`

**Files:**
- Create: `snapshot.py`
- Test: `tests/test_snapshot.py`

**Interfaces:**
- Consumes: `finding.Finding`/`Section` (to reconstruct for rendering), `report._format_finding` (reuse for added/removed rendering).
- Produces:
  - `SNAPSHOT_VERSION = 1`.
  - `COMPARE_FIELDS = ("program", "arguments", "trigger", "runs_as", "signature", "signer", "flags", "detail", "error")`.
  - `snapshot_data(sections: List[Section]) -> dict`: `{"version": SNAPSHOT_VERSION, "sections": [s.to_dict() for s in sections]}`.
  - `save_snapshot(sections: List[Section], path: str) -> int`: write `snapshot_data` as indented JSON; return the number of findings written.
  - `load_snapshot(path: str) -> dict`: read+parse; raise `SnapshotError` (a module exception) on a missing file, bad JSON, or a dict without a `sections` list.
  - `DiffResult = namedtuple("DiffResult", "added removed changed")` where `added`/`removed` are finding dicts and `changed` is a list of `(old, new)` pairs.
  - `diff_snapshots(old_data: dict, new_data: dict) -> DiffResult`: flatten findings from each (`sections[*].findings`), index by `_identity(f) = (f.get("location",""), f.get("source",""), f.get("name",""))`, and compute added/removed/changed. Changed = same identity and `{k: f.get(k) for k in COMPARE_FIELDS}` differ.
  - `format_diff(diff: DiffResult, baseline: str) -> str`: an "== Changes since <baseline> ==" report with **Added**, **Removed**, **Changed** groups. Added/removed render each finding via `report._format_finding(Finding(**d))`. Changed shows the finding name and, per differing field, `    <field>: <old> -> <new>`. End with a summary line `"<a> added, <r> removed, <c> changed."`; when all zero, the body is `"No changes."`.

- [ ] **Step 1: Write failing tests.** Build `Section`/`Finding` objects; round-trip through `snapshot_data`/JSON.
  - `test_snapshot_data_shape` (version + sections), `test_save_returns_count` + file is valid JSON.
  - `test_load_errors`: missing path, `"{ bad json"`, and `{"nope": 1}` each raise `SnapshotError`.
  - Diff: `test_added`, `test_removed`, `test_no_changes` (identical → empty DiffResult), `test_changed_flag_added` (same identity, a new flag → in changed with `flags` delta), `test_reorder_not_a_change` (same findings in different order → no changes), `test_identity_uses_location_source_name`.
  - `test_format_diff_groups` (added/removed/changed all present → the three headings and the summary counts), `test_format_diff_no_changes` ("No changes.").
- [ ] **Step 2:** `python3 -m unittest tests.test_snapshot -v`. Expected: fail (no module).
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `python3 -m unittest -v`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: snapshot save and diff`

---

### Task 3: CLI — `--save-snapshot` / `--diff`

**Files:**
- Modify: `pershunt.py`
- Test: `tests/test_cli.py` (add cases)

**Interfaces:**
- Consumes: `snapshot.save_snapshot`, `load_snapshot`, `diff_snapshots`, `format_diff`, `SnapshotError`.
- `build_parser` adds a mutually exclusive group: `--save-snapshot FILE`, `--diff FILE`.
- `main`: after building `sections` (honoring `--only`/`--include-system` exactly as today):
  - `--save-snapshot`: `n = save_snapshot(sections, path)`; print `"Saved snapshot of {n} findings to {path}"`; return 0.
  - `--diff`: `try: old = load_snapshot(path) except SnapshotError as e:` print `"cannot read snapshot: {e}"` and return 1; else print `format_diff(diff_snapshots(old, snapshot.snapshot_data(sections)), path)`; return 0.
  - neither: the current report path.

- [ ] **Step 1: Write failing tests** (temp home + the launchd isolation already in `MainTests`; use a temp snapshot path):
  - `test_save_snapshot_writes_file` (file created, valid JSON, exit 0, message printed).
  - `test_save_then_diff_scoped` (save, then diff the same scope with no changes → "No changes.").
  - `test_diff_reports_added` (save; add a plist to the temp home's LaunchAgents; diff → the new label under "Added").
  - `test_diff_missing_file_exits` (`--diff /no/such.json` → return 1, message, no traceback).
  - `test_save_and_diff_mutually_exclusive` (`SystemExit` when both passed).
- [ ] **Step 2:** `python3 -m unittest tests.test_cli -v`. Expected: fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `python3 -m unittest -v` (all pass). Then the real end-to-end run on this Mac, scoped so it needs no `sudo`/password and never calls `sfltool`:
  - `python3 pershunt.py --only launchd --save-snapshot /tmp/pershunt-base.json` → "Saved snapshot …".
  - `lab/plant_user_agent.sh`; `python3 pershunt.py --only launchd --diff /tmp/pershunt-base.json` → the test agent under **Added**.
  - `lab/cleanup.sh`; `python3 pershunt.py --only launchd --diff /tmp/pershunt-base.json` → the test agent under **Removed**; `rm /tmp/pershunt-base.json`.
- [ ] **Step 5:** Commit: `feat: --save-snapshot and --diff`

---

### Task 4: README + close-out

**Files:**
- Modify: `README.md`

- [ ] **Step 1:** Update `README.md`: Lesson 6 row done; document `--save-snapshot FILE` / `--diff FILE`, that they honor `--only`/`--include-system`, the identity/change model, and the line-number caveat. Note the lab reuses the Lesson 1 scripts (no new lab script). Mark all six lessons complete.
- [ ] **Step 2:** `python3 -m unittest` (all pass). Commit: `docs: Lesson 6 in README; lessons 1-6 complete`

---

## Self-Review

- **Spec coverage:** the design's Lesson 6 row (snapshots: save a baseline, report added/removed/changed) → Tasks 2, 3. The by-hand analog in Task 1 uses the existing `--json`.
- **Step scan:** each code step gives a signature or exact behavior; `format_diff` layout is pinned by its tests.
- **Type consistency:** `save_snapshot`/`load_snapshot`/`diff_snapshots`/`format_diff`/`snapshot_data`/`SnapshotError`/`COMPARE_FIELDS` names are used consistently across Tasks 2–3; reuses `Section.to_dict`, `Finding(**d)`, and `report._format_finding`.
- **Review Focus:** all five have owning tests; #1 and #4 also exercised by the real run.
- **Proportion:** one new module reusing the existing serialization and report rendering; no model change, no new dependency.
