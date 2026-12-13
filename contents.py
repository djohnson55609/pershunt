"""Fingerprints of what a startup item actually runs.

The command line can stay the same while the file behind it is rewritten.
"""

import errno
import hashlib
import json
import os
import stat
from typing import Dict, List


# Anyone can make a huge (sparse) file for free; reading it would stall the
# scan, and a stalled scan reports nothing. Past these sizes, size and times
# stand in for the contents. ctime cannot be set back without root.
MAX_HASHED = 64 << 20
_budget = [512 << 20]  # bytes hashed by this process
_seen: Dict[tuple, str] = {}


def open_regular(path: str):
    """Open a regular file for reading. A FIFO or device raises, never blocks."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a regular file")
    return os.fdopen(fd, "rb")


def file_digest(path: str) -> str:
    """A hash of the file, or a description of why there isn't one."""
    try:
        f = open_regular(path)
    except FileNotFoundError:
        return "missing"
    except OSError as e:
        if e.errno == errno.EINVAL:
            return "not a regular file"
        # Unreadable: size and time still change when the file is replaced.
        try:
            info = os.stat(path)
        except OSError:
            return "unreadable"
        return "unreadable {} {}".format(info.st_size, info.st_mtime_ns)
    with f:
        info = os.fstat(f.fileno())
        key = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if key in _seen:
            return _seen[key]
        if info.st_size > min(MAX_HASHED, _budget[0]):
            return "large {} {} {}".format(info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        _budget[0] -= info.st_size
        digest = hashlib.sha256()
        left = info.st_size  # a file that keeps growing must not keep us here
        while left > 0:
            block = f.read(min(left, 1 << 20))
            if not block:
                break
            digest.update(block)
            left -= len(block)
    _seen[key] = digest.hexdigest()
    return _seen[key]


def digest(*parts) -> str:
    """One hash over several values, keeping the boundaries between them."""
    return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()


def file_entries(paths: List[str]) -> List[Dict[str, str]]:
    """One {path, fingerprint} for each of `paths` that exists."""
    return [{"path": p, "fingerprint": file_digest(p)}
            for p in paths if os.path.lexists(p)]
