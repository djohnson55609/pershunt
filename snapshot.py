"""Save a baseline of what the checks find, and diff a later run against it.

A single scan says what's set to run now; a baseline plus a later scan says
what changed — and something new at startup is the clearest persistence signal.
"""

import json
from collections import namedtuple
from typing import List

from finding import Finding, Section
from report import _format_finding

SNAPSHOT_VERSION = 1

# The fields that make a finding "the same but changed" when they differ.
# (location/source/name are identity, compared separately.)
COMPARE_FIELDS = ("program", "arguments", "trigger", "runs_as",
                  "signature", "signer", "flags", "detail", "error")

DiffResult = namedtuple("DiffResult", "added removed changed")


class SnapshotError(Exception):
    """A snapshot file that can't be read or isn't a snapshot."""


def snapshot_data(sections: List[Section]) -> dict:
    return {"version": SNAPSHOT_VERSION, "sections": [s.to_dict() for s in sections]}


def _all_findings(data: dict) -> List[dict]:
    return [f for s in data.get("sections", []) for f in s.get("findings", [])]


def save_snapshot(sections: List[Section], path: str) -> int:
    data = snapshot_data(sections)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return len(_all_findings(data))


def load_snapshot(path: str) -> dict:
    try:
        with open(path) as f:
            data = json.load(f)
    except OSError as e:
        raise SnapshotError("cannot open {}: {}".format(path, e.strerror or e))
    except ValueError as e:
        raise SnapshotError("not valid JSON: {}".format(e))
    if not isinstance(data, dict) or not isinstance(data.get("sections"), list):
        raise SnapshotError("not a pershunt snapshot (no 'sections')")
    return data


def _identity(f: dict):
    return (f.get("location", ""), f.get("source", ""), f.get("name", ""))


def _material(f: dict) -> dict:
    return {k: f.get(k) for k in COMPARE_FIELDS}


def diff_snapshots(old_data: dict, new_data: dict) -> DiffResult:
    old = {_identity(f): f for f in _all_findings(old_data)}
    new = {_identity(f): f for f in _all_findings(new_data)}
    added = [new[i] for i in new if i not in old]
    removed = [old[i] for i in old if i not in new]
    changed = [(old[i], new[i]) for i in new
               if i in old and _material(old[i]) != _material(new[i])]
    return DiffResult(added=added, removed=removed, changed=changed)


def _render(finding_dict: dict) -> List[str]:
    return _format_finding(Finding(**finding_dict))


def _changed_lines(old: dict, new: dict) -> List[str]:
    lines = ["  " + (new.get("name") or new.get("source", ""))]
    for field in COMPARE_FIELDS:
        if old.get(field) != new.get(field):
            lines.append("    {}: {} -> {}".format(field, old.get(field), new.get(field)))
    return lines


def format_diff(diff: DiffResult, baseline: str) -> str:
    lines = ["== Changes since {} ==".format(baseline), ""]
    if not (diff.added or diff.removed or diff.changed):
        lines.append("No changes.")
    else:
        if diff.added:
            lines.append("Added:")
            for f in diff.added:
                lines.extend(_render(f))
            lines.append("")
        if diff.removed:
            lines.append("Removed:")
            for f in diff.removed:
                lines.extend(_render(f))
            lines.append("")
        if diff.changed:
            lines.append("Changed:")
            for old, new in diff.changed:
                lines.extend(_changed_lines(old, new))
            lines.append("")
    lines.append("{} added, {} removed, {} changed.".format(
        len(diff.added), len(diff.removed), len(diff.changed)))
    return "\n".join(lines) + "\n"
