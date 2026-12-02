"""Classify who signed a program, using macOS's `codesign` tool."""

import os
import subprocess
from typing import Callable, List, Optional, Tuple

APPLE = "apple"              # Apple's own code ("Software Signing")
DEVELOPER = "developer"      # signed with a real identity, e.g. a Developer ID
ADHOC = "adhoc"              # signed with no identity: integrity, not authorship
UNSIGNED = "unsigned"        # no signature at all
MISSING = "missing"          # the program file doesn't exist
SCRIPT = "not-a-binary"      # a script (#!); scripts aren't code-signed
UNKNOWN = "unknown"          # codesign failed or said something unexpected

# A runner takes argv and returns (exit code, stdout + stderr).
Runner = Callable[[List[str]], Tuple[int, str]]


def run_command(args: List[str]) -> Tuple[int, str]:
    result = subprocess.run(args, capture_output=True, text=True, timeout=10)
    return result.returncode, result.stdout + result.stderr


def _is_script(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return False  # can't read it; let codesign have a go


def check_signature(path: Optional[str], runner: Runner = run_command) -> Tuple[str, str]:
    """Return (category, signer) for the program at `path`."""
    if path is None or not os.path.isfile(path):
        return MISSING, ""
    if _is_script(path):
        return SCRIPT, ""
    try:
        _, output = runner(["codesign", "-dv", "--verbose=2", path])
    except (OSError, subprocess.TimeoutExpired):
        return UNKNOWN, ""

    if "not signed at all" in output:
        return UNSIGNED, ""
    if "Signature=adhoc" in output:
        return ADHOC, ""
    for line in output.splitlines():
        if line.startswith("Authority="):
            # The first Authority line is the signer; the rest is the
            # chain up to Apple's root certificate.
            signer = line[len("Authority="):]
            if signer == "Software Signing":
                return APPLE, signer
            return DEVELOPER, signer
    return UNKNOWN, ""
