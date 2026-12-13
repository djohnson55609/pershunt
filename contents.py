"""Fingerprints of what a startup item actually runs.

The command line can stay the same while the file behind it is rewritten.
"""

import hashlib
import json
import os
import stat
from typing import Dict, List


def file_digest(path: str) -> str:
    """A hash of the file, or a description of why there isn't one."""
    try:
        # O_NONBLOCK: opening a FIFO must not wait for a writer.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except FileNotFoundError:
        return "missing"
    except OSError:
        # Unreadable: size and time still change when the file is replaced.
        try:
            info = os.stat(path)
        except OSError:
            return "unreadable"
        return "unreadable {} {}".format(info.st_size, info.st_mtime_ns)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return "not a regular file"
        digest = hashlib.sha256()
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def digest(*parts) -> str:
    """One hash over several values, keeping the boundaries between them."""
    return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()


def file_entries(paths: List[str]) -> List[Dict[str, str]]:
    """One {path, fingerprint} for each of `paths` that exists."""
    return [{"path": p, "fingerprint": file_digest(p)}
            for p in paths if os.path.lexists(p)]
