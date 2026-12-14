"""Check shell startup files (zsh and bash) for suspicious lines.

Unlike launchd, a shell startup file is just commands, so a finding here is a
single suspicious *line*, not a whole file.
"""

import os
import re
import shlex
from typing import Callable, List

from contents import file_digest, file_entries, open_regular
from finding import Finding, Section
from permissions import writable_by_others

FLAG_DOWNLOAD_RUN = "downloads and runs code"
FLAG_DECODE_RUN = "decodes or evals hidden code"
FLAG_REVERSE_SHELL = "possible reverse shell"
FLAG_OVERRIDE = "overrides a command"
FLAG_BACKGROUND = "launches a background process"
FLAG_PATH = "prepends PATH with an unusual directory"
FLAG_SOURCE = "sources a file from an unusual location"
FLAG_WRITABLE_OTHERS = "startup file is writable by other users"
FLAG_UNREADABLE = "unreadable file"

TEMP_PREFIXES = ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders",
                 "/Users/Shared")

# Overriding one of these can steal a password or hijack authentication.
# (Aliasing ls/grep for colour is normal, so those are deliberately absent.)
AUTH_COMMANDS = "sudo|su|ssh|scp|sftp|ssh-add|security|doas|login"

_DOWNLOAD_RUN = re.compile(
    r"\b(curl|wget|fetch)\b.*\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh)\b", re.I)
_NC_EXEC = re.compile(r"\bnc\b.*\s-e\b", re.I)
_BASE64_D = re.compile(r"\bbase64\b.*(-d\b|-D\b|--decode\b)", re.I)
_OPENSSL_D = re.compile(r"\bopenssl\b.*\benc\b.*\s-d\b", re.I)
_XXD_R = re.compile(r"\bxxd\b.*\s-r\b", re.I)
# eval of a bare variable: eval "$X", eval $x, eval ${x} — but NOT eval "$(cmd)".
_EVAL_VAR = re.compile(r"\beval\b\s+[\"']?\$[A-Za-z_{]")
# eval of a command substitution that fetches/decodes (path_helper has none of these).
_EVAL_BAD_SUBST = re.compile(r"\beval\b.*(\$\(|`).*(curl|wget|base64|openssl|echo)\b", re.I)
_ALIAS_OVERRIDE = re.compile(r"\balias\s+(" + AUTH_COMMANDS + r")\s*=")
_FUNC_OVERRIDE = re.compile(r"^(" + AUTH_COMMANDS + r")\s*\(\)")
_NOHUP = re.compile(r"\bnohup\b")


def _strip_inline_comment(code: str) -> str:
    # Heuristic: drop a trailing " #..." comment. Good enough for rc files;
    # a '#' inside a quoted string with a leading space is a rare edge case.
    return code.split(" #", 1)[0].strip()


# A real PATH assignment: PATH= at the start, after whitespace/;/&/|, or after
# `export ` — but NOT as the tail of MANPATH=, PYTHONPATH=, DYLD_LIBRARY_PATH=, …
_PATH_STRING = re.compile(r"(?:^|[;&|\s]|export\s+)PATH=(\S*)")
# zsh's lowercase `path` array: path=(...) sets/prepends, path+=(...) appends.
_PATH_ARRAY = re.compile(r"(?:^|[;&|\s])path(\+?=)\(([^)]*)\)")
_PATH_REF = re.compile(r"\$\{?(PATH|path)\b")


def _bad_prepend(entries: List[str]) -> bool:
    """True if any directory searched before the existing $PATH is unusual."""
    ref = [i for i, e in enumerate(entries) if _PATH_REF.search(e)]
    prepended = entries[:ref[0]] if ref else entries
    for e in prepended:
        e = e.strip("\"'")
        if e in ("", "."):
            return True
        if e.startswith(TEMP_PREFIXES):
            return True
        if not e.startswith("/") and not e.startswith("$"):
            return True  # a relative directory
    return False


def _flags_path(code: str) -> bool:
    m = _PATH_STRING.search(code)
    if m:
        return _bad_prepend(m.group(1).strip("\"'").split(":"))
    m = _PATH_ARRAY.search(code)
    if m:
        if m.group(1) == "+=":
            return False  # appends to the end: searched last, not a shadow
        return _bad_prepend(m.group(2).split())
    return False


def _flags_source(code: str) -> bool:
    m = re.match(r"(?:\.|source)\s+(\S+)", code)
    if not m:
        return False
    target = m.group(1).strip("\"'")
    return target.startswith(TEMP_PREFIXES)


def analyze_line(line: str) -> List[str]:
    """Return the flags a single startup-file line trips (empty = clean)."""
    s = line.strip()
    if not s or s.startswith("#"):
        return []
    code = _strip_inline_comment(s)
    if not code or code.startswith("#"):
        return []

    flags = []
    if _DOWNLOAD_RUN.search(code):
        flags.append(FLAG_DOWNLOAD_RUN)
    if "/dev/tcp/" in code or "/dev/udp/" in code or _NC_EXEC.search(code):
        flags.append(FLAG_REVERSE_SHELL)
    if (_BASE64_D.search(code) or _OPENSSL_D.search(code) or _XXD_R.search(code)
            or _EVAL_VAR.search(code) or _EVAL_BAD_SUBST.search(code)):
        flags.append(FLAG_DECODE_RUN)
    if _ALIAS_OVERRIDE.search(code) or _FUNC_OVERRIDE.search(code):
        flags.append(FLAG_OVERRIDE)
    if _NOHUP.search(code) or (code.rstrip().endswith("&")
                               and not code.rstrip().endswith("&&")):
        flags.append(FLAG_BACKGROUND)
    if _flags_path(code):
        flags.append(FLAG_PATH)
    if _flags_source(code):
        flags.append(FLAG_SOURCE)
    return flags


MAX_SHELL_FILE = 4 << 20


def scan_file(path: str, runs_as: str, trigger: str,
              writable: Callable = writable_by_others) -> List[Finding]:
    """One Finding per suspicious line in `path`, plus a file-level finding if
    the file is writable by other users. A missing file yields nothing."""
    if not os.path.exists(path):
        return []
    try:
        with open_regular(path) as f:
            data = f.read(MAX_SHELL_FILE + 1)
        if len(data) > MAX_SHELL_FILE:
            raise OSError("too large to examine")
        lines = data.decode("utf-8", errors="replace").splitlines()
    except OSError as e:
        return [Finding(location="shell", source=path, name=os.path.basename(path),
                        runs_as=runs_as, error=str(e), flags=[FLAG_UNREADABLE])]

    findings = []
    for lineno, line in enumerate(lines, 1):
        flags = analyze_line(line)
        if flags:
            findings.append(Finding(
                location="shell", source=path, name="{}:{}".format(path, lineno),
                detail=line.strip(), trigger=trigger, runs_as=runs_as, flags=flags))
    if writable(path):
        findings.append(Finding(
            location="shell", source=path, name=os.path.basename(path),
            trigger=trigger, runs_as=runs_as, flags=[FLAG_WRITABLE_OTHERS]))
    return findings


SHELL_EXPLANATION = (
    "Files your shell runs at startup. One line in any of them runs on every "
    "shell, with no admin rights. zsh reads .zshenv (every shell), .zprofile "
    "and .zlogin (login), and .zshrc (interactive); bash uses .bash_profile / "
    ".profile and .bashrc; /etc holds system-wide versions. Windows: a "
    "PowerShell profile. Linux: the same .bashrc / .profile."
)


def _shell_files(home):
    j = os.path.join
    user = [
        (j(home, ".zshenv"), "user", "every zsh (even scripts)"),
        (j(home, ".zprofile"), "user", "login shells"),
        (j(home, ".zshrc"), "user", "interactive shells"),
        (j(home, ".zlogin"), "user", "login shells"),
        (j(home, ".zlogout"), "user", "logout"),
        (j(home, ".bash_profile"), "user", "login shells (bash)"),
        (j(home, ".bashrc"), "user", "interactive shells (bash)"),
        (j(home, ".bash_login"), "user", "login shells (bash)"),
        (j(home, ".profile"), "user", "login shells"),
    ]
    etc = [
        ("/etc/zshenv", "all users", "every zsh (even scripts)"),
        ("/etc/zprofile", "all users", "login shells"),
        ("/etc/zshrc", "all users", "interactive shells"),
        ("/etc/zlogin", "all users", "login shells"),
        ("/etc/zlogout", "all users", "logout"),
        ("/etc/profile", "all users", "login shells"),
        ("/etc/bashrc", "all users", "interactive shells (bash)"),
    ]
    return user + etc


MAX_SOURCED = 50
# The lexer is slow, so it only sees ordinary lines and so much of a file.
MAX_LEXED_LINE = 4096
MAX_LEXED_FILE = 256 << 10

# A command can start after one of these words, or after ; & | ( ).
_BEFORE_COMMAND = {"then", "else", "elif", "do", "if", "while", "until", "!",
                   "{", "builtin", "command", "time"}


def sourced_in(line: str, home: str) -> List[str]:
    """The files one line loads, where the name can be read without running it."""
    if len(line) > MAX_LEXED_LINE or ("." not in line and "source" not in line):
        return []
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        words = list(lexer)
    except ValueError:  # an unfinished quote
        return []
    found = []
    for i, word in enumerate(words):
        if word not in ("source", "."):
            continue
        before = words[i - 1] if i else ""
        if before and before not in _BEFORE_COMMAND and before.strip(";&|()"):
            continue
        rest = words[i + 1:i + 3]
        if rest[:1] == ["--"]:
            rest = rest[1:]
        if not rest:
            continue
        target = rest[0]
        for prefix in ("~/", "$HOME/", "${HOME}/"):
            if target.startswith(prefix):
                target = os.path.join(home, target[len(prefix):])
                break
        if os.path.isabs(target) and "$" not in target and "\0" not in target:
            found.append(target)
    return found


def sourced_files(path: str, home: str) -> List[str]:
    """Files that `path` loads. One level only; relative names and other
    variables are left out."""
    try:
        with open_regular(path) as f:
            text = f.read(MAX_LEXED_FILE).decode("utf-8", errors="replace")
    except OSError:
        return []
    return [s for line in text.splitlines() for s in sourced_in(line.strip(), home)]


def shell_section(home: str) -> Section:
    findings = []
    for path, runs_as, trigger in _shell_files(home):
        findings.extend(scan_file(path, runs_as, trigger))
    startup = [p for p, _, _ in _shell_files(home)]
    sourced = [s for p in startup for s in sourced_files(p, home)]
    sourced = [s for s in dict.fromkeys(sourced) if s not in startup][:MAX_SOURCED]
    return Section(key="shell", title="Shell startup files",
                   explanation=SHELL_EXPLANATION, findings=findings,
                   # A sourced file is listed even when absent: creating it is the change.
                   files=file_entries(startup) + [
                       {"path": p, "fingerprint": file_digest(p)} for p in sourced])
