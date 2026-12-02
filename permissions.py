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

    # A non-root owner controls the file (they can chmod it at will).
    if info.st_uid != 0:
        return True
    # Group-writable, and the group isn't root/wheel: members can write.
    if (info.st_mode & stat_module.S_IWGRP) and info.st_gid != 0:
        return True
    # World-writable: anyone can write.
    if info.st_mode & stat_module.S_IWOTH:
        return True
    return False
