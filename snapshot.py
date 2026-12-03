"""Save a baseline of what the checks find, and diff a later run against it.

A single scan says what's set to run now; a baseline plus a later scan says
what changed — and something new at startup is the clearest persistence signal.
"""

import dataclasses
import json
from collections import namedtuple
from typing import List

from finding import Finding, Section
from report import _clean, _format_finding

_FINDING_FIELDS = {f.name for f in dataclasses.fields(Finding)}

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
    try:
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
    except OSError as e:
        raise SnapshotError("cannot write {}: {}".format(path, e.strerror or e))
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


def _group_by_identity(findings: List[dict]) -> dict:
    groups = {}
    for f in findings:
        groups.setdefault(_identity(f), []).append(f)
    return groups


def diff_snapshots(old_data: dict, new_data: dict) -> DiffResult:
    old_f = _all_findings(old_data)
    new_f = _all_findings(new_data)
    old = _group_by_identity(old_f)
    new = _group_by_identity(new_f)
    added, removed, changed = [], [], []

    # Identities in new-first order, then old-only ones — stable and deduped.
    for ident in list(dict.fromkeys([_identity(f) for f in new_f]
                                    + [_identity(f) for f in old_f])):
        o = old.get(ident, [])
        n = new.get(ident, [])
        if len(o) == 1 and len(n) == 1:
            if _material(o[0]) != _material(n[0]):
                changed.append((o[0], n[0]))
            continue
        # An identity shared by several findings (reachable in BTM, where the
        # name is attacker-controlled) can't be matched 1:1, so match by value
        # and never drop one. Pure add/remove (one side empty) falls here too.
        unmatched = list(n)
        unmatched_material = [_material(f) for f in n]
        for of in o:
            om = _material(of)
            if om in unmatched_material:
                i = unmatched_material.index(om)
                unmatched.pop(i)
                unmatched_material.pop(i)
            else:
                removed.append(of)
        added.extend(unmatched)
    return DiffResult(added=added, removed=removed, changed=changed)


def _finding_from_dict(d: dict) -> Finding:
    # Build defensively: drop unknown keys (a future/hand-edited snapshot) and
    # supply the required fields, so rendering a stored finding never raises.
    kw = {k: v for k, v in d.items() if k in _FINDING_FIELDS}
    for required in ("location", "source", "name"):
        kw.setdefault(required, "")
    return Finding(**kw)


def _render(finding_dict: dict) -> List[str]:
    return _format_finding(_finding_from_dict(finding_dict))


def _changed_lines(old: dict, new: dict) -> List[str]:
    # Every interpolated value is attacker-controlled plist/dump text, so it
    # goes through _clean — the same escaping added/removed findings get.
    lines = ["  " + _clean(new.get("name") or new.get("source", ""))]
    for field in COMPARE_FIELDS:
        if old.get(field) != new.get(field):
            lines.append("    {}: {} -> {}".format(
                field, _clean(str(old.get(field))), _clean(str(new.get(field)))))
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
