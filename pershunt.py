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

from check_launchd import user_agents_section
from finding import Section
from report import format_text, to_json
from signing import check_signature

# Each check takes (home, signer) and returns its Sections.
# Later lessons add "shell", "cron" and "btm".
CHECKS: Dict[str, Callable[[str, Callable], List[Section]]] = {
    "launchd": lambda home, signer: [user_agents_section(home, signer)],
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
    return parser


def main(argv: Optional[List[str]] = None, home: Optional[str] = None,
         signer: Callable = check_signature) -> int:
    args = build_parser().parse_args(argv)
    if home is None:
        home = real_home()

    names = [args.only] if args.only else sorted(CHECKS)
    sections: List[Section] = []
    for name in names:
        sections.extend(CHECKS[name](home, signer))

    print(to_json(sections) if args.json else format_text(sections, brief=args.brief))
    return 0


if __name__ == "__main__":
    sys.exit(main())
