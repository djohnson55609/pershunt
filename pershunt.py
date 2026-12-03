#!/usr/bin/env python3
"""pershunt: find and explain everything set to start automatically on this Mac.

Read-only: it never writes, loads or unloads anything.
"""

import sys

# Don't write __pycache__ folders: under sudo they'd be owned by root and left
# in the project. This must run before our own modules are imported.
sys.dont_write_bytecode = True

import argparse  # noqa: E402
import os  # noqa: E402
import pwd  # noqa: E402
from typing import Callable, Dict, List, Mapping, Optional  # noqa: E402

from check_btm import btm_section
from check_cron import cron_section
from check_launchd import launchd_sections
from check_shell import shell_section
from finding import Section
from report import format_text, to_json
from signing import check_signature
import snapshot

# Each check takes (home, signer, include_system) and returns its Sections.
CHECKS: Dict[str, Callable[[str, Callable, bool], List[Section]]] = {
    "launchd": launchd_sections,
    "shell": lambda home, signer, include_system: [shell_section(home)],
    "cron": lambda home, signer, include_system: [cron_section(home)],
    "btm": lambda home, signer, include_system: [btm_section()],
}


def real_home(environ: Mapping[str, str] = os.environ,
              euid: Optional[int] = None,
              getpwnam: Callable = pwd.getpwnam) -> str:
    """The invoking user's home folder, even when run with sudo."""
    if euid is None:
        euid = os.geteuid()
    sudo_user = environ.get("SUDO_USER")
    if euid == 0 and sudo_user:
        return getpwnam(sudo_user).pw_dir
    return os.path.expanduser("~")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pershunt",
        description="Find and explain macOS persistence (read-only).")
    parser.add_argument("--brief", action="store_true",
                        help="hide the explanation under each section")
    parser.add_argument("--json", action="store_true",
                        help="print machine-readable JSON instead of text")
    parser.add_argument("--only", choices=sorted(CHECKS),
                        help="run just one check")
    parser.add_argument("--include-system", action="store_true",
                        help="also scan Apple's items under /System (read-only)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--save-snapshot", metavar="FILE",
                       help="save the current findings as a baseline FILE")
    group.add_argument("--diff", metavar="FILE",
                       help="report what changed since the baseline FILE")
    return parser


def main(argv: Optional[List[str]] = None, home: Optional[str] = None,
         signer: Callable = check_signature) -> int:
    args = build_parser().parse_args(argv)
    if home is None:
        home = real_home()

    names = [args.only] if args.only else sorted(CHECKS)
    sections: List[Section] = []
    for name in names:
        sections.extend(CHECKS[name](home, signer, args.include_system))

    if args.save_snapshot:
        try:
            n = snapshot.save_snapshot(sections, args.save_snapshot)
        except snapshot.SnapshotError as e:
            print("cannot write snapshot: {}".format(e))
            return 1
        print("Saved snapshot of {} findings to {}".format(n, args.save_snapshot))
        return 0

    if args.diff:
        try:
            old = snapshot.load_snapshot(args.diff)
        except snapshot.SnapshotError as e:
            print("cannot read snapshot: {}".format(e))
            return 1
        diff = snapshot.diff_snapshots(old, snapshot.snapshot_data(sections))
        print(snapshot.format_diff(diff, args.diff))
        return 0

    print(to_json(sections) if args.json else format_text(sections, brief=args.brief))
    return 0


if __name__ == "__main__":
    sys.exit(main())
