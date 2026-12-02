"""Turn Sections of Findings into a readable report, or JSON."""

import json
import shlex
import textwrap
from typing import List

from finding import Finding, Section

WIDTH = 78


def _plural(n: int, word: str) -> str:
    return "{} {}{}".format(n, word, "" if n == 1 else "s")


def _clean(text: str) -> str:
    """Escape anything that isn't safely printable.

    Plist text is attacker-controlled. Without this, a newline in a label can
    forge report lines, and a terminal escape code (ESC[8m) can make the rest
    of the report, flags included, invisible. U+202E can reverse text on screen.
    """
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in text
    )


def _format_finding(f: Finding) -> List[str]:
    lines = ["  " + _clean(f.name), "    file:      " + _clean(f.source)]
    if f.detail:
        lines.append("    line:      " + _clean(f.detail))
    if f.program is not None:
        command = " ".join(shlex.quote(part) for part in [f.program] + f.arguments)
        lines.append("    runs:      " + _clean(command))
    if f.trigger:
        lines.append("    trigger:   " + _clean(f.trigger))
    if f.program is not None or f.trigger:
        lines.append("    runs as:   " + f.runs_as)
    if f.signature:
        signed = f.signature + (" (" + f.signer + ")" if f.signer else "")
        lines.append("    signature: " + _clean(signed))
    if f.error:
        lines.append("    error: " + _clean(f.error))
    lines.extend("    ! " + _clean(flag) for flag in f.flags)
    return lines


def format_text(sections: List[Section], brief: bool = False) -> str:
    lines = []
    total = flagged = 0
    for s in sections:
        lines.append("== {} ==".format(s.title))
        if not brief:
            lines.extend(textwrap.wrap(s.explanation, WIDTH,
                                       initial_indent="  ", subsequent_indent="  "))
        lines.append("")
        if s.skipped:
            lines.append("  skipped: " + s.skipped)
        elif not s.findings:
            lines.append("  No items found.")
        for f in s.findings:
            lines.extend(_format_finding(f))
            lines.append("")
            total += 1
            flagged += 1 if f.flags else 0
        if s.skipped or not s.findings:
            lines.append("")
    lines.append("{}, {} flagged. Flags are hints, not verdicts.".format(
        _plural(total, "item"), flagged))
    return "\n".join(lines) + "\n"


def to_json(sections: List[Section]) -> str:
    return json.dumps({"sections": [s.to_dict() for s in sections]}, indent=2)
