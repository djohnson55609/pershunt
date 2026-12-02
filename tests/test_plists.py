import os
import plistlib
import tempfile
import unittest

from plists import PlistError, load_plist


class LoadPlistTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def write_plist(self, name, value, fmt=plistlib.FMT_XML):
        p = self.path(name)
        with open(p, "wb") as f:
            plistlib.dump(value, f, fmt=fmt)
        return p

    def write_bytes(self, name, data):
        p = self.path(name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_loads_xml(self):
        p = self.write_plist("a.plist", {"Label": "a"})
        self.assertEqual(load_plist(p), {"Label": "a"})

    def test_loads_binary(self):
        p = self.write_plist("b.plist", {"Label": "b"}, fmt=plistlib.FMT_BINARY)
        self.assertEqual(load_plist(p), {"Label": "b"})

    def test_malformed_raises(self):
        p = self.write_bytes("bad.plist", b"<plist><dict>")
        with self.assertRaises(PlistError):
            load_plist(p)

    def test_garbage_raises(self):
        p = self.write_bytes("junk.plist", b"\x00\x01not a plist at all")
        with self.assertRaises(PlistError):
            load_plist(p)

    def test_bad_date_raises(self):
        # Python 3.9's plistlib raises AttributeError for this, not a parse error.
        p = self.write_bytes(
            "date.plist",
            b'<?xml version="1.0"?><plist version="1.0"><dict>'
            b"<key>Label</key><date>nope</date></dict></plist>",
        )
        with self.assertRaises(PlistError) as ctx:
            load_plist(p)
        self.assertIn("malformed", str(ctx.exception))

    def test_array_root_raises(self):
        p = self.write_plist("arr.plist", ["a"])
        with self.assertRaises(PlistError) as ctx:
            load_plist(p)
        self.assertIn("not a dictionary", str(ctx.exception))

    def test_missing_file_raises(self):
        with self.assertRaises(PlistError):
            load_plist(self.path("nope.plist"))


if __name__ == "__main__":
    unittest.main()
