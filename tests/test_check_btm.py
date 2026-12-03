import unittest

import check_btm as cb
from check_btm import (
    btm_section,
    is_hidden,
    item_flags,
    parse_dumpbtm,
    run_dumpbtm,
    runs_as_for,
)

# Synthetic dumpbtm output: a -2 block, a root (0) block with a legacy daemon,
# and a 501 block with a hidden item, a null-developer item, and an Apple item.
SAMPLE = """\
========================
 Records for UID -2 : FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE
========================

 ServiceManagement migrated: true
 LaunchServices registered: false

 Items:

 #1:
                 UUID: 11111111-1111-1111-1111-111111111111
                 Name: Example Corp
       Developer Name: Example Corp
                 Type: developer (0x20)
                Flags: [  ] (0)
          Disposition: [disabled, allowed, visible, not notified] (0x2)
           Identifier: com.example.helper
                  URL: (null)
           Generation: 0
  Embedded Item Identifiers:
    #1: 16.com.example.helper

========================
 Records for UID 0 : FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000
========================

 ServiceManagement migrated: false
 LaunchServices registered: false

 Items:

 #1:
                 UUID: 22222222-2222-2222-2222-222222222222
                 Name: com.example.daemon
       Developer Name: Example Corp
      Team Identifier: ABCDE12345
                 Type: legacy daemon (0x10010)
                Flags: [ legacy ] (0x1)
          Disposition: [enabled, allowed, visible, notified] (0xb)
           Identifier: com.example.daemon

========================
 Records for UID 501 : 86DF6910-A4FB-44DA-AF25-EB74DEA89027
========================

 ServiceManagement migrated: true
 LaunchServices registered: true

 Items:

 #1:
                 UUID: 33333333-3333-3333-3333-333333333333
                 Name: SneakyThing
       Developer Name: (null)
                 Type: login item (0x4)
                Flags: [  ] (0)
          Disposition: [enabled, allowed, hidden, not notified] (0x1)
           Identifier: com.sneaky.thing
      Executable Path: /Users/Shared/sneaky

 #2:
                 UUID: 44444444-4444-4444-4444-444444444444
                 Name: Calculator
       Developer Name: Apple
                 Type: login item (0x4)
                Flags: [  ] (0)
          Disposition: [enabled, allowed, visible, notified] (0xb)
           Identifier: com.apple.calculator

 #3:
                 UUID: 55555555-5555-5555-5555-555555555555
                 Name: com.apple.helper
       Developer Name: (null)
                 Type: developer (0x20)
                Flags: [  ] (0)
          Disposition: [enabled, allowed, visible, notified] (0xb)
           Identifier: com.apple.helper

 #4:
                 UUID: 66666666-6666-6666-6666-666666666666
                 Name: Signed Helper
       Developer Name: (null)
      Team Identifier: APPLE12345
                 Type: developer (0x20)
                Flags: [  ] (0)
          Disposition: [enabled, allowed, visible, notified] (0xb)
           Identifier: com.vendor.helper
"""


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.items = parse_dumpbtm(SAMPLE)

    def test_parse_multiple_uid_blocks(self):
        self.assertEqual([i.uid for i in self.items], ["-2", "0", "501", "501", "501", "501"])

    def test_item_count(self):
        self.assertEqual(len(self.items), 6)

    def test_fields_captured(self):
        daemon = self.items[1]
        self.assertEqual(daemon.fields["Name"], "com.example.daemon")
        self.assertEqual(daemon.fields["Team Identifier"], "ABCDE12345")
        self.assertEqual(daemon.fields["Type"], "legacy daemon (0x10010)")

    def test_optional_fields(self):
        # The -2 developer item has no Team Identifier / Executable Path.
        self.assertNotIn("Team Identifier", self.items[0].fields)
        self.assertNotIn("Executable Path", self.items[0].fields)
        # The sneaky item has an Executable Path.
        self.assertEqual(self.items[2].fields["Executable Path"], "/Users/Shared/sneaky")

    def test_block_labels_not_item_fields(self):
        for item in self.items:
            self.assertNotIn("ServiceManagement migrated", item.fields)
            self.assertNotIn("LaunchServices registered", item.fields)
            self.assertNotIn("Items", item.fields)

    def test_embedded_sublist_ignored(self):
        # "Embedded Item Identifiers" and its "#1: ..." child are not fields,
        # and the child must not start a new item.
        self.assertNotIn("Embedded Item Identifiers", self.items[0].fields)
        self.assertEqual(len(self.items), 6)


class HelperTests(unittest.TestCase):
    def test_runs_as_from_uid(self):
        self.assertEqual(runs_as_for("0"), "root")
        self.assertEqual(runs_as_for("-2"), "all users")
        self.assertEqual(runs_as_for("501"), "user")

    def test_is_hidden_true_when_no_visible(self):
        self.assertTrue(is_hidden("[enabled, allowed, hidden, not notified] (0x1)"))

    def test_is_hidden_false_when_visible(self):
        self.assertFalse(is_hidden("[enabled, allowed, visible, notified] (0xb)"))


class FlagTests(unittest.TestCase):
    def flags_for(self, name):
        items = parse_dumpbtm(SAMPLE)
        item = [i for i in items if i.fields.get("Name") == name][0]
        return item_flags(item)

    def test_hidden_flagged(self):
        self.assertIn(cb.FLAG_HIDDEN, self.flags_for("SneakyThing"))

    def test_visible_not_flagged(self):
        self.assertNotIn(cb.FLAG_HIDDEN, self.flags_for("Calculator"))

    def test_no_developer_flagged(self):
        self.assertIn(cb.FLAG_NO_DEVELOPER, self.flags_for("SneakyThing"))

    def test_spoofed_apple_name_still_flagged(self):
        # A com.apple.* Identifier is self-reported and must NOT suppress the
        # flag — an attacker would just name their item com.apple.something.
        self.assertIn(cb.FLAG_NO_DEVELOPER, self.flags_for("com.apple.helper"))

    def test_null_dev_with_team_not_flagged(self):
        # A Team Identifier is real signer info, so its presence clears it.
        self.assertNotIn(cb.FLAG_NO_DEVELOPER, self.flags_for("Signed Helper"))

    def test_named_developer_not_flagged(self):
        self.assertNotIn(cb.FLAG_NO_DEVELOPER, self.flags_for("Example Corp"))

    def test_legacy_flagged(self):
        self.assertIn(cb.FLAG_LEGACY, self.flags_for("com.example.daemon"))


class RunDumpbtmTests(unittest.TestCase):
    def test_dumpbtm_missing_binary_no_crash(self):
        rc, out = run_dumpbtm(["/nonexistent/pershunt-sfltool-xyz", "dumpbtm"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(out, "")


class SectionTests(unittest.TestCase):
    def section(self, text, rc=0):
        return btm_section(runner=lambda args: (rc, text))

    def test_section_identity(self):
        s = self.section("", rc=127)
        self.assertEqual(s.key, "btm")
        self.assertEqual(s.title, "Login Items and background items")
        self.assertIn("background", s.explanation.lower())

    def test_failure_empty_section(self):
        self.assertEqual(self.section("", rc=127).findings, [])

    def test_failure_sets_skipped(self):
        # A failed dump must not read as "clean" — it's skipped, not empty.
        s = self.section("", rc=127)
        self.assertTrue(s.skipped)
        self.assertIn("sfltool", s.skipped)

    def test_finding_fields(self):
        s = self.section(SAMPLE)
        self.assertEqual(len(s.findings), 6)
        sneaky = [f for f in s.findings if f.name == "SneakyThing"][0]
        self.assertEqual(sneaky.source, "Background Task Management (UID 501)")
        self.assertEqual(sneaky.trigger, "login item")
        self.assertEqual(sneaky.runs_as, "user")
        self.assertEqual(sneaky.detail, "/Users/Shared/sneaky")
        self.assertIn(cb.FLAG_HIDDEN, sneaky.flags)
        self.assertIn(cb.FLAG_NO_DEVELOPER, sneaky.flags)
        daemon = [f for f in s.findings if f.name == "com.example.daemon"][0]
        self.assertEqual(daemon.runs_as, "root")
        self.assertIn("ABCDE12345", daemon.signer)


if __name__ == "__main__":
    unittest.main()
