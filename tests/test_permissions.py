import stat as stat_module
import unittest
from types import SimpleNamespace

from permissions import (
    replaceable_by_non_root,
    writable_by_non_root,
    writable_by_others,
)


def stat(uid, gid, mode):
    """A fake os.stat result with just the fields the check reads."""
    return lambda path: SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)


def stat_map(entries):
    """A fake os.stat keyed by path: {path: (uid, gid, mode)}; missing -> ENOENT."""
    def _stat(path):
        if path not in entries:
            raise FileNotFoundError(path)
        uid, gid, mode = entries[path]
        return SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)
    return _stat


def raises(exc):
    def _stat(path):
        raise exc
    return _stat


class WritableByNonRootTests(unittest.TestCase):
    def test_root_owned_0644_is_safe(self):
        self.assertFalse(writable_by_non_root("/x", stat(0, 0, 0o644)))

    def test_root_owned_0755_is_safe(self):
        self.assertFalse(writable_by_non_root("/x", stat(0, 0, 0o755)))

    def test_non_root_owner_with_write_bit_is_writable(self):
        # user-owned, owner can write (e.g. the lab's 0755 script).
        self.assertTrue(writable_by_non_root("/x", stat(501, 0, 0o644)))

    def test_non_root_owner_without_write_bit_is_safe(self):
        # Real case: /usr/sbin/uucico is owned by _uucp (uid 4) but mode 0555,
        # read-only and SIP-restricted. Owning it != being able to write it.
        self.assertFalse(writable_by_non_root("/x", stat(4, 0, 0o555)))

    def test_world_writable_is_writable(self):
        self.assertTrue(writable_by_non_root("/x", stat(0, 0, 0o646)))

    def test_group_writable_non_root_group_is_writable(self):
        # gid 80 is the admin group: its members (normal users) could write.
        self.assertTrue(writable_by_non_root("/x", stat(0, 80, 0o664)))

    def test_group_writable_root_group_is_safe(self):
        self.assertFalse(writable_by_non_root("/x", stat(0, 0, 0o664)))

    def test_unstattable_file_not_found_is_false(self):
        self.assertFalse(writable_by_non_root("/x", raises(FileNotFoundError())))

    def test_unstattable_permission_denied_is_false(self):
        self.assertFalse(writable_by_non_root("/x", raises(PermissionError())))


STICKY = stat_module.S_ISVTX


class WritableByOthersTests(unittest.TestCase):
    # For a startup file, the owner editing their own file is normal; the risk
    # is someone ELSE being able to. So this judges group/other write only.
    def test_owner_only_write_is_safe(self):
        self.assertFalse(writable_by_others("/x", stat(501, 20, 0o644)))

    def test_group_writable_flagged(self):
        self.assertTrue(writable_by_others("/x", stat(501, 20, 0o664)))

    def test_world_writable_flagged(self):
        self.assertTrue(writable_by_others("/x", stat(0, 0, 0o666)))

    def test_owner_write_only_even_if_non_root(self):
        # 0644 user-owned dotfile: writable_by_non_root says True (owner can
        # write), but writable_by_others says False (no one else can).
        self.assertTrue(writable_by_non_root("/x", stat(501, 20, 0o644)))
        self.assertFalse(writable_by_others("/x", stat(501, 20, 0o644)))

    def test_unstattable_is_false(self):
        self.assertFalse(writable_by_others("/x", raises(FileNotFoundError())))


class ReplaceableByNonRootTests(unittest.TestCase):
    def test_writable_file_is_replaceable(self):
        # If the file itself is writable, the parent doesn't matter.
        fake = stat_map({"/d/f": (501, 0, 0o644), "/d": (0, 0, 0o755)})
        self.assertTrue(replaceable_by_non_root("/d/f", fake))

    def test_safe_file_in_writable_parent_is_replaceable(self):
        # Root-owned read-only file, but a user owns the folder: they can
        # delete and recreate it. This is the common privesc case.
        fake = stat_map({"/d/f": (0, 0, 0o644), "/d": (501, 0, 0o755)})
        self.assertTrue(replaceable_by_non_root("/d/f", fake))

    def test_safe_file_in_sticky_writable_parent_is_safe(self):
        # A sticky world-writable dir (like /tmp): you can't delete a file
        # you don't own, so a root-owned file there is not replaceable.
        fake = stat_map({"/d/f": (0, 0, 0o644), "/d": (0, 0, 0o777 | STICKY)})
        self.assertFalse(replaceable_by_non_root("/d/f", fake))

    def test_safe_file_in_safe_parent_is_safe(self):
        fake = stat_map({"/d/f": (0, 0, 0o644), "/d": (0, 0, 0o755)})
        self.assertFalse(replaceable_by_non_root("/d/f", fake))

    def test_unstattable_parent_is_safe(self):
        fake = stat_map({"/d/f": (0, 0, 0o644)})  # "/d" missing
        self.assertFalse(replaceable_by_non_root("/d/f", fake))


if __name__ == "__main__":
    unittest.main()
