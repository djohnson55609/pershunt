"""Shared records that every check returns and the report reads."""

from dataclasses import asdict, dataclass, field
from typing import List, Optional


@dataclass
class Finding:
    """One autostart item found in one location."""

    location: str            # which check found it, e.g. "user-launchagents"
    source: str              # file it came from
    name: str                # label, or line, identifying the item
    program: Optional[str] = None
    arguments: List[str] = field(default_factory=list)
    trigger: str = ""        # when it runs, e.g. "at load (login), kept alive"
    runs_as: str = "user"    # "user" or "root"
    signature: str = ""      # category from signing.py
    signer: str = ""         # who signed it, if anyone
    flags: List[str] = field(default_factory=list)
    error: str = ""          # set when the item couldn't be read
    detail: str = ""         # the offending line, for line-level findings
    fingerprint: str = ""    # hash of what runs, see contents.py

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Section:
    """All findings for one location, plus what to tell the reader about it."""

    key: str
    title: str
    explanation: str
    findings: List[Finding]
    skipped: str = ""        # non-empty = check couldn't run; the reason why
    # Whole startup files, {path, fingerprint}: a change no line rule flags still shows.
    files: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)
