"""Check the Background Task Management (BTM) database: macOS's central list
of login items and background items, read with `sfltool dumpbtm`.
"""

import re
import subprocess
from collections import namedtuple
from typing import Callable, List, Tuple

from finding import Finding, Section

FLAG_HIDDEN = "runs hidden from the Login Items list"
FLAG_NO_DEVELOPER = "no identified developer"
FLAG_LEGACY = "registered via the legacy ServiceManagement API"

# Block-level labels that appear inside a UID block but are not item fields.
_BLOCK_LABELS = {"ServiceManagement migrated", "LaunchServices registered", "Items"}

_UID_HEADER = re.compile(r"Records for UID\s+(-?\d+)\s*:")
_ITEM_START = re.compile(r"^\s*#\d+:\s*$")          # an item header: " #1:"
_FIELD = re.compile(r"^\s*([A-Za-z][A-Za-z ]*?):\s?(.*)$")

BtmItem = namedtuple("BtmItem", "uid fields")


def parse_dumpbtm(text: str) -> List[BtmItem]:
    items = []
    uid = ""
    current = None          # the item dict being filled, or None
    in_embedded = False     # inside the "Embedded Item Identifiers" sublist
    for line in text.splitlines():
        header = _UID_HEADER.search(line)
        if header:
            uid = header.group(1)
            current = None
            in_embedded = False
            continue
        if line.startswith("====") or not line.strip():
            continue
        if _ITEM_START.match(line):
            current = {}
            items.append(BtmItem(uid=uid, fields=current))
            in_embedded = False
            continue
        if current is None:
            continue  # block preamble before the first item
        m = _FIELD.match(line)
        if not m:
            continue
        label, value = m.group(1).strip(), m.group(2).strip()
        if label == "Embedded Item Identifiers":
            in_embedded = True  # its indented "#k:" children follow; skip them
            continue
        if in_embedded or label in _BLOCK_LABELS:
            continue
        current[label] = value
    return items


def runs_as_for(uid: str) -> str:
    if uid == "0":
        return "root"
    if uid == "-2":
        return "all users"
    return "user"


def is_hidden(disposition: str) -> bool:
    # Disposition looks like "[enabled, allowed, visible, notified] (0xb)".
    return "hidden" in disposition or "visible" not in disposition


def _type_label(raw_type: str) -> str:
    # "legacy daemon (0x10010)" -> "legacy daemon"
    return re.sub(r"\s*\(0x[0-9a-fA-F]+\)\s*$", "", raw_type).strip()


def _no_developer(item: BtmItem) -> bool:
    # Judge only by whether real signer fields are present. The Identifier and
    # Name are self-reported by whatever registered the item (never verified
    # against a signature here), so an attacker could name their item
    # com.apple.anything — we must not let that text clear the flag.
    dev = item.fields.get("Developer Name", "").strip()
    if dev and dev != "(null)":
        return False
    if item.fields.get("Team Identifier", "").strip():
        return False
    return True


def item_flags(item: BtmItem) -> List[str]:
    flags = []
    if is_hidden(item.fields.get("Disposition", "")):
        flags.append(FLAG_HIDDEN)
    if _no_developer(item):
        flags.append(FLAG_NO_DEVELOPER)
    type_label = _type_label(item.fields.get("Type", ""))
    if "legacy" in type_label or "legacy" in item.fields.get("Flags", "").lower():
        flags.append(FLAG_LEGACY)
    return flags


def run_dumpbtm(args: List[str]) -> Tuple[int, str]:
    # Like run_crontab: a missing/slow sfltool must not crash the report.
    try:
        result = subprocess.run(args, capture_output=True, text=True,
                                errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return 127, ""
    return result.returncode, result.stdout


BTM_EXPLANATION = (
    "The Background Task Management database: macOS's central list of login "
    "items and background items (System Settings > Login Items & Extensions). "
    "An item that is hidden, or has no identified developer, is worth a look; "
    "a 'legacy' entry is a LaunchDaemon/agent from the old API. Windows: the "
    "Startup apps list. Linux: ~/.config/autostart."
)


def _item_finding(item: BtmItem) -> Finding:
    f = item.fields
    name = f.get("Name") or f.get("Identifier") or f.get("UUID", "(unknown)")
    signer = f.get("Developer Name", "")
    if f.get("Team Identifier"):
        signer = "{} ({})".format(signer, f["Team Identifier"]).strip()
    return Finding(
        location="btm",
        source="Background Task Management (UID {})".format(item.uid),
        name=name,
        detail=f.get("Executable Path") or f.get("Identifier", ""),
        trigger=_type_label(f.get("Type", "")),
        runs_as=runs_as_for(item.uid),
        signer=signer,
        flags=item_flags(item),
    )


def btm_section(runner: Callable = None) -> Section:
    # Resolve at call time (not as a default) so a module-level patch of
    # run_dumpbtm takes effect in tests.
    runner = runner or run_dumpbtm
    # Absolute path on purpose: a security tool must not let a `sfltool`
    # planted earlier in PATH hijack the scan (and the bare name can also hang).
    rc, out = runner(["/usr/bin/sfltool", "dumpbtm"])
    section = Section(key="btm", title="Login Items and background items",
                      explanation=BTM_EXPLANATION, findings=[])
    if rc != 0:
        # sfltool itself succeeds (rc 0) even with no items, so a non-zero code
        # is a real failure (e.g. denied) — mark it skipped, not empty, so it
        # doesn't read as "nothing is set to run."
        section.skipped = ("sfltool dumpbtm failed (rc={}) — it needs root, "
                           "so run pershunt with sudo to include this").format(rc)
    else:
        section.findings = [_item_finding(i) for i in parse_dumpbtm(out)]
    return section
