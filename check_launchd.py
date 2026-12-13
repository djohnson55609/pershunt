"""Check launchd jobs (LaunchAgents and LaunchDaemons) for persistence."""

import os
import stat
import re
from typing import Callable, List, Optional, Tuple

from contents import digest, file_digest
from finding import Finding, Section
from permissions import replaceable_by_non_root
from plists import PlistError, load_plist
from signing import ADHOC, MISSING, UNSIGNED, check_signature

FLAG_TEMP_DIR = "program in temporary or shared folder"
FLAG_HIDDEN_DIR = "program in hidden folder"
FLAG_MISSING = "program missing"
FLAG_UNSIGNED = "unsigned program"
FLAG_ADHOC = "ad-hoc signed program"
FLAG_INLINE = "runs inline code"
FLAG_LABEL_MISMATCH = "label does not match file name"
FLAG_APPLE_LABEL = "imitates an Apple label"
FLAG_NO_PROGRAM = "no program specified"
FLAG_UNREADABLE = "unreadable plist"
FLAG_RELATIVE = "relative program path"
FLAG_WRITABLE_NONROOT = "runs as root but file is writable by a non-root user"

# Lowercase: APFS ignores case, so /TMP/x runs the same file as /tmp/x.
# /var/folders holds each user's $TMPDIR.
TEMP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
                 "/var/folders/", "/private/var/folders/", "/users/shared/")

# Interpreter name -> the switch letter that means "run the code that follows".
# For shells that's -c; for them -e means "exit on error", which is harmless.
INLINE_LETTER = {"sh": "c", "bash": "c", "zsh": "c", "dash": "c", "ksh": "c",
                 "python": "c", "perl": "e", "ruby": "e", "osascript": "e",
                 "node": "e", "php": "r"}
# "python3.9" -> "python", "python2" -> "python", "bash" -> "bash"
INTERPRETER_NAME = re.compile(r"^([a-z]+?)[0-9.]*$")
SIGNATURE_FLAGS = {MISSING: FLAG_MISSING, UNSIGNED: FLAG_UNSIGNED, ADHOC: FLAG_ADHOC}

USER_AGENTS_EXPLANATION = (
    "Jobs that launchd starts inside your login session, running as you. "
    "Anything in ~/Library/LaunchAgents is loaded at every login, and adding "
    "one needs no admin rights, which makes it a favourite for attackers. "
    "Windows: the HKCU Run key or a per-user scheduled task. "
    "Linux: a systemd --user unit."
)

SYSTEM_AGENTS_EXPLANATION = (
    "LaunchAgents installed for all users in /Library/LaunchAgents. An admin "
    "puts them here, but each one runs in a user's login session, as that "
    "user. Windows: the HKLM Run key. Linux: /etc/xdg/autostart."
)

SYSTEM_DAEMONS_EXPLANATION = (
    "LaunchDaemons in /Library/LaunchDaemons run as root at boot, before "
    "anyone logs in, unless a UserName key says otherwise. A root daemon that "
    "runs a file a non-root user can edit is a privilege-escalation risk. "
    "Windows: a service. Linux: a systemd system unit."
)

SYSTEM_LIBRARY_EXPLANATION = (
    "Apple's own launchd jobs under /System. They are protected by System "
    "Integrity Protection, so even root cannot modify them, which is why "
    "malware can't hide here and why label checks are turned off for them."
)


def program_and_args(plist: dict) -> Tuple[Optional[str], List[str]]:
    """What the job runs. `Program`, if present, overrides ProgramArguments[0]."""
    raw = plist.get("ProgramArguments", [])
    if isinstance(raw, str):
        raw = [raw]
    elif not isinstance(raw, list):
        raw = []
    argv = [str(item) for item in raw]

    if "Program" in plist:
        return str(plist["Program"]), argv[1:]
    if argv:
        return argv[0], argv[1:]
    return None, []


def describe_trigger(plist: dict, at_load_label: str = "at load (login)") -> str:
    """Say in plain words when launchd will run this job.

    `at_load_label` lets a daemon say "at load (boot)" rather than "(login)":
    a daemon is loaded at boot, an agent at the user's login.
    """
    parts = []
    if plist.get("Disabled") is True:
        parts.append("disabled")
    if plist.get("RunAtLoad") is True:
        parts.append(at_load_label)
    keep_alive = plist.get("KeepAlive")
    if keep_alive is True or isinstance(keep_alive, dict):
        parts.append("kept alive")
    if "StartInterval" in plist:
        parts.append("every {} s".format(plist["StartInterval"]))
    if "StartCalendarInterval" in plist:
        parts.append("on a schedule")
    if "WatchPaths" in plist:
        parts.append("when watched paths change")
    if "QueueDirectories" in plist:
        parts.append("when a queue folder fills")
    if "Sockets" in plist:
        parts.append("on network connection")
    return ", ".join(parts) or "on demand only"


def _path_flags(program: str) -> List[str]:
    if not os.path.isabs(program):
        return [FLAG_RELATIVE]
    flags = []
    # Judge both the path as written (normpath turns "/tmp/../Users/x" into
    # "/Users/x") and where it really leads once symlinks are followed: an
    # innocent-looking /Users/alice/bin/tool can be a link into /tmp.
    for path in (os.path.normpath(program), os.path.realpath(program)):
        if path.lower().startswith(TEMP_PREFIXES) and FLAG_TEMP_DIR not in flags:
            flags.append(FLAG_TEMP_DIR)
        folders = path.split("/")[:-1]  # every part except the file name
        hidden = any(p.startswith(".") and p not in (".", "..") for p in folders)
        if hidden and FLAG_HIDDEN_DIR not in flags:
            flags.append(FLAG_HIDDEN_DIR)
    return flags


def _skip_env(program: str, args: List[str]) -> Tuple[str, List[str]]:
    """`/usr/bin/env [-i] [VAR=x] bash -c ...` really runs bash: look past env."""
    if os.path.basename(program) != "env":
        return program, args
    for i, arg in enumerate(args):
        if not arg.startswith("-") and "=" not in arg:
            return arg, args[i + 1:]
    return program, []


def _inline_code(program: str, args: List[str]) -> bool:
    program, args = _skip_env(program, args)
    match = INTERPRETER_NAME.match(os.path.basename(program))
    letter = INLINE_LETTER.get(match.group(1)) if match else None
    if letter is None:
        return False
    # Only switches before the first non-switch argument belong to the
    # interpreter: in `python3 tool.py -c conf.ini`, -c belongs to tool.py.
    for arg in args:
        if not arg.startswith("-") or arg == "-":
            return False
        if not arg.startswith("--") and letter in arg[1:]:
            return True  # covers -c, and combined forms like -lc or -ec
    return False


def _root_runs_writable_file(plist_path: str, program: Optional[str],
                             args: List[str], writable: Callable) -> bool:
    """True if anything a root job runs is writable by a non-root user:
    its own plist, the program, or a file it is handed as an argument.

    The argument case matters because an interpreter (``/bin/sh``, ``python``)
    is itself root-owned and safe, while the script it runs — passed as an
    argument — is the thing that actually executes as root.
    """
    candidates = [plist_path]
    # Only an absolute path names a specific file. A relative name like "true"
    # is resolved by launchd on PATH; os.stat here would be wrong.
    if program and os.path.isabs(program):
        candidates.append(program)
    for arg in args:
        if os.path.isabs(arg) and os.path.exists(arg):
            candidates.append(arg)
    return any(writable(c) for c in candidates)


def _finding_from_plist(path: str, plist: dict, location: str, runs_as: str,
                        signer: Callable, check_labels: bool = True,
                        writable: Callable = replaceable_by_non_root) -> Finding:
    filename = os.path.basename(path)
    label = plist.get("Label")
    label = str(label) if label is not None else ""
    program, args = program_and_args(plist)

    # A daemon runs as root unless the plist names another user to run as.
    username = plist.get("UserName")
    if username is not None:
        runs_as = str(username)

    # A daemon is loaded at boot; an agent at the user's login.
    at_load = "at load (boot)" if "launchdaemon" in location.lower() else "at load (login)"
    finding = Finding(
        location=location, source=path, name=label or filename,
        program=program, arguments=args,
        trigger=describe_trigger(plist, at_load), runs_as=runs_as,
    )

    if program is None:
        finding.flags.append(FLAG_NO_PROGRAM)
    else:
        finding.flags.extend(_path_flags(program))
        finding.signature, finding.signer = signer(program)
        if finding.signature in SIGNATURE_FLAGS:
            finding.flags.append(SIGNATURE_FLAGS[finding.signature])
        if _inline_code(program, args):
            finding.flags.append(FLAG_INLINE)

    # Apple's /System files legitimately use any label they like and are
    # SIP-locked, so the two label flags would only be noise there.
    if check_labels:
        if not label or filename != label + ".plist":
            finding.flags.append(FLAG_LABEL_MISMATCH)
        if label.startswith("com.apple."):
            finding.flags.append(FLAG_APPLE_LABEL)

    if finding.runs_as == "root" and _root_runs_writable_file(path, program, args, writable):
        finding.flags.append(FLAG_WRITABLE_NONROOT)
    finding.fingerprint = digest(
        path, label, program, args, file_digest(path),
        [file_digest(p) for p in [program] + args if p and os.path.isabs(p)])
    return finding


def scan_launch_dir(directory: str, location: str, runs_as: str,
                    signer: Callable = check_signature, check_labels: bool = True,
                    writable: Callable = replaceable_by_non_root) -> List[Finding]:
    """One Finding per .plist file in `directory`. A missing folder means none."""
    try:
        names = sorted(os.listdir(directory))
    except FileNotFoundError:
        return []

    findings = []
    for name in names:
        path = os.path.join(directory, name)
        if not name.endswith(".plist"):
            continue
        try:
            # isfile() says False when permission is denied, hiding the item.
            if not stat.S_ISREG(os.stat(path).st_mode):
                continue
        except FileNotFoundError:
            continue
        except OSError as e:
            findings.append(Finding(location=location, source=path, name=name,
                                    runs_as=runs_as, error=str(e.strerror or e),
                                    flags=[FLAG_UNREADABLE]))
            continue
        try:
            findings.append(_finding_from_plist(path, load_plist(path), location,
                                                runs_as, signer, check_labels,
                                                writable))
        except Exception as e:  # noqa: BLE001
            # Whatever one file contains, it must not hide the others.
            error = str(e) if isinstance(e, PlistError) else (
                "cannot examine: {}".format(type(e).__name__))
            findings.append(Finding(location=location, source=path, name=name,
                                    runs_as=runs_as, error=error,
                                    flags=[FLAG_UNREADABLE],
                                    fingerprint=digest(path, file_digest(path))))
    return findings


def _launch_section(key: str, title: str, explanation: str, directory: str,
                    runs_as: str, signer: Callable,
                    check_labels: bool = True) -> Section:
    section = Section(key=key, title=title, explanation=explanation, findings=[])
    try:
        section.findings = scan_launch_dir(directory, key, runs_as, signer,
                                           check_labels=check_labels)
    except OSError as e:
        section.skipped = "cannot read {}: {}".format(directory, e.strerror or e)
    return section


def user_agents_section(home: str, signer: Callable = check_signature) -> Section:
    return _launch_section("user-launchagents", "User LaunchAgents",
                           USER_AGENTS_EXPLANATION,
                           os.path.join(home, "Library", "LaunchAgents"),
                           "user", signer)


# The real system directories. Named as module constants so tests can point
# them at temp dirs instead of the live machine.
SYSTEM_AGENTS_DIR = "/Library/LaunchAgents"
SYSTEM_DAEMONS_DIR = "/Library/LaunchDaemons"
SYSTEM_LIBRARY_AGENTS_DIR = "/System/Library/LaunchAgents"
SYSTEM_LIBRARY_DAEMONS_DIR = "/System/Library/LaunchDaemons"


def system_agents_section(signer: Callable = check_signature) -> Section:
    return _launch_section("system-launchagents", "System LaunchAgents",
                           SYSTEM_AGENTS_EXPLANATION,
                           SYSTEM_AGENTS_DIR, "user", signer)


def system_daemons_section(signer: Callable = check_signature) -> Section:
    return _launch_section("system-launchdaemons", "System LaunchDaemons",
                           SYSTEM_DAEMONS_EXPLANATION,
                           SYSTEM_DAEMONS_DIR, "root", signer)


def system_library_agents_section(signer: Callable = check_signature) -> Section:
    return _launch_section("system-library-launchagents",
                           "/System LaunchAgents (Apple)",
                           SYSTEM_LIBRARY_EXPLANATION,
                           SYSTEM_LIBRARY_AGENTS_DIR, "user", signer,
                           check_labels=False)


def system_library_daemons_section(signer: Callable = check_signature) -> Section:
    return _launch_section("system-library-launchdaemons",
                           "/System LaunchDaemons (Apple)",
                           SYSTEM_LIBRARY_EXPLANATION,
                           SYSTEM_LIBRARY_DAEMONS_DIR, "root", signer,
                           check_labels=False)


def launchd_sections(home: str, signer: Callable = check_signature,
                     include_system: bool = False) -> List[Section]:
    """Every launchd section. /System is included only when asked for."""
    sections = [user_agents_section(home, signer),
                system_agents_section(signer),
                system_daemons_section(signer)]
    if include_system:
        sections.append(system_library_agents_section(signer))
        sections.append(system_library_daemons_section(signer))
    return sections
