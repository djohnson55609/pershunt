import unittest
from types import SimpleNamespace

from permissions import writable_by_non_root


def stat(uid, gid, mode):
    """A fake os.stat result with just the fields the check reads."""
    return lambda path: SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)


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


if __name__ == "__main__":
    unittest.main()
