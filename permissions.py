"""Decide whether a non-root user could modify a file.

This is the heart of the Lesson 2 privilege-escalation check: a program that
runs as root is only as safe as the set of people who can change it (or its
plist). If a non-root user can write the file, they can make root run their
code.
"""

import os
import stat as stat_module
from typing import Callable


def writable_by_non_root(path: str, stat_fn: Callable = os.stat) -> bool:
    """True if some non-root user could modify the file at `path`.

    `stat_fn` follows symlinks by default (os.stat), so we judge the real
    target. A file we can't stat returns False: not being able to read it is
    not the same as it being exposed.
    """
    try:
        info = stat_fn(path)
    except OSError:
        return False

    mode = info.st_mode
    # Writable as it currently stands by a non-root user. We check the actual
    # write bits, not just ownership: a read-only file owned by a system
    # account (e.g. /usr/sbin/uucico, owned by _uucp, mode 0555 and SIP-locked)
    # is not something a user can change, even though its owner isn't root.
    if info.st_uid != 0 and (mode & stat_module.S_IWUSR):
        return True
    if info.st_gid != 0 and (mode & stat_module.S_IWGRP):
        return True
    if mode & stat_module.S_IWOTH:
        return True
    return False
