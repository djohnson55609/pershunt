import json
import os
import tempfile
import unittest

import snapshot
from finding import Finding, Section
from snapshot import (
    SnapshotError,
    diff_snapshots,
    format_diff,
    load_snapshot,
    save_snapshot,
    snapshot_data,
)


def section(findings):
    return Section(key="launchd", title="User LaunchAgents", explanation="", findings=findings)


def finding(name, **kw):
    values = dict(location="user-launchagents",
                  source="/Users/alice/Library/LaunchAgents/" + name + ".plist",
                  name=name, program="/usr/bin/true", arguments=[], trigger="at load (login)",
                  runs_as="user", signature="apple", signer="Software Signing", flags=[])
    values.update(kw)
    return Finding(**values)


class SnapshotDataTests(unittest.TestCase):
    def test_snapshot_data_shape(self):
        d = snapshot_data([section([finding("a")])])
        self.assertEqual(d["version"], snapshot.SNAPSHOT_VERSION)
        self.assertEqual(d["sections"][0]["findings"][0]["name"], "a")

    def test_save_returns_count_and_writes_json(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "snap.json")
        n = save_snapshot([section([finding("a"), finding("b")])], path)
        self.assertEqual(n, 2)
        with open(path) as f:
            self.assertEqual(len(json.load(f)["sections"][0]["findings"]), 2)


class LoadErrorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, text):
        path = os.path.join(self.tmp.name, "x.json")
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_missing_file(self):
        with self.assertRaises(SnapshotError):
            load_snapshot(os.path.join(self.tmp.name, "nope.json"))

    def test_bad_json(self):
        with self.assertRaises(SnapshotError):
            load_snapshot(self.write("{ not valid"))

    def test_missing_sections_key(self):
        with self.assertRaises(SnapshotError):
            load_snapshot(self.write('{"version": 1}'))


class DiffTests(unittest.TestCase):
    def data(self, findings):
        return snapshot_data([section(findings)])

    def test_no_changes(self):
        d = self.data([finding("a"), finding("b")])
        diff = diff_snapshots(d, d)
        self.assertEqual((diff.added, diff.removed, diff.changed), ([], [], []))

    def test_added(self):
        old = self.data([finding("a")])
        new = self.data([finding("a"), finding("b")])
        diff = diff_snapshots(old, new)
        self.assertEqual([f["name"] for f in diff.added], ["b"])
        self.assertEqual(diff.removed, [])

    def test_removed(self):
        old = self.data([finding("a"), finding("b")])
        new = self.data([finding("a")])
        diff = diff_snapshots(old, new)
        self.assertEqual([f["name"] for f in diff.removed], ["b"])

    def test_changed_flag_added(self):
        old = self.data([finding("a", flags=[])])
        new = self.data([finding("a", flags=["runs inline code"])])
        diff = diff_snapshots(old, new)
        self.assertEqual(len(diff.changed), 1)
        o, n = diff.changed[0]
        self.assertEqual(o["flags"], [])
        self.assertEqual(n["flags"], ["runs inline code"])

    def test_reorder_not_a_change(self):
        old = self.data([finding("a"), finding("b")])
        new = self.data([finding("b"), finding("a")])
        diff = diff_snapshots(old, new)
        self.assertEqual((diff.added, diff.removed, diff.changed), ([], [], []))

    def test_identity_uses_location_source_name(self):
        # Same name but different source = a different item (added + removed).
        old = self.data([finding("a", source="/one.plist")])
        new = self.data([finding("a", source="/two.plist")])
        diff = diff_snapshots(old, new)
        self.assertEqual(len(diff.added), 1)
        self.assertEqual(len(diff.removed), 1)
        self.assertEqual(diff.changed, [])


class FormatDiffTests(unittest.TestCase):
    def data(self, findings):
        return snapshot_data([section(findings)])

    def test_format_diff_groups(self):
        old = self.data([finding("gone"), finding("same")])
        new = self.data([finding("new"), finding("same", trigger="kept alive")])
        out = format_diff(diff_snapshots(old, new), "base.json")
        self.assertIn("Added", out)
        self.assertIn("new", out)
        self.assertIn("Removed", out)
        self.assertIn("gone", out)
        self.assertIn("Changed", out)
        self.assertIn("trigger:", out)
        self.assertIn("at load (login) -> kept alive", out)
        self.assertIn("1 added, 1 removed, 1 changed.", out)

    def test_format_diff_no_changes(self):
        d = self.data([finding("a")])
        self.assertIn("No changes.", format_diff(diff_snapshots(d, d), "base.json"))


if __name__ == "__main__":
    unittest.main()
