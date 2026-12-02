import json
import unittest

from finding import Finding, Section
from report import format_text, to_json

EXPLAIN = "Jobs launchd starts at login. Windows: Run key."


def finding(name="com.example.a", flags=None, **kw):
    values = dict(location="user-launchagents",
                  source="/Users/alice/Library/LaunchAgents/" + name + ".plist",
                  name=name, program="/bin/sh",
                  arguments=["-c", "date >> /Users/alice/my log.txt"],
                  trigger="at load (login)", runs_as="user",
                  signature="apple", signer="Software Signing",
                  flags=list(flags or []))
    values.update(kw)
    return Finding(**values)


def section(findings, skipped=""):
    return Section(key="user-launchagents", title="User LaunchAgents",
                   explanation=EXPLAIN, findings=findings, skipped=skipped)


class FormatTextTests(unittest.TestCase):
    def test_heading_and_explanation(self):
        out = format_text([section([])])
        self.assertIn("User LaunchAgents", out)
        self.assertIn("Windows: Run key.", out)

    def test_brief_hides_explanation(self):
        out = format_text([section([])], brief=True)
        self.assertIn("User LaunchAgents", out)
        self.assertNotIn("Windows: Run key.", out)

    def test_empty_section_message(self):
        self.assertIn("No items found.", format_text([section([])]))

    def test_skipped_section(self):
        out = format_text([section([], skipped="cannot read folder")])
        self.assertIn("skipped: cannot read folder", out)
        self.assertNotIn("No items found.", out)

    def test_finding_fields_shown(self):
        out = format_text([section([finding()])])
        for text in ("com.example.a", "/Users/alice/Library/LaunchAgents/com.example.a.plist",
                     "/bin/sh -c", "at load (login)", "user",
                     "apple (Software Signing)"):
            self.assertIn(text, out)

    def test_argument_with_space_is_quoted(self):
        out = format_text([section([finding()])])
        self.assertIn("'date >> /Users/alice/my log.txt'", out)

    def test_flags_prefixed(self):
        out = format_text([section([finding(flags=["runs inline code"])])])
        self.assertIn("! runs inline code", out)

    def test_error_shown(self):
        bad = Finding(location="user-launchagents", source="/x/bad.plist",
                      name="bad.plist", error="malformed plist: oops",
                      flags=["unreadable plist"])
        out = format_text([section([bad])])
        self.assertIn("error: malformed plist: oops", out)
        self.assertIn("! unreadable plist", out)

    def test_control_characters_escaped(self):
        # A label that tries to forge a line and then hide the rest (ESC[8m).
        evil = "com.example.helper\n    file:      /Library/x.plist\n\x1b[8m"
        out = format_text([section([finding(name=evil, flags=["unsigned program"],
                                            arguments=["-c", "a\rb"])])])
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\r", out)
        file_lines = [l for l in out.splitlines() if l.lstrip().startswith("file:")]
        self.assertEqual(len(file_lines), 1, out)
        self.assertIn("com.example.helper\\n", out)
        self.assertIn("! unsigned program", out)

    def test_bidi_override_escaped(self):
        # U+202E reverses the text after it on screen: "gpj.exe" tricks.
        out = format_text([section([finding(name="com.example.‮gpj")])])
        self.assertNotIn("‮", out)
        self.assertIn("\\u202e", out)

    def test_summary_counts(self):
        out = format_text([section([finding("a", ["x"]), finding("b"), finding("c", ["y"])])])
        self.assertTrue(out.rstrip().endswith(
            "3 items, 2 flagged. Flags are hints, not verdicts."), out)

    def test_summary_singular(self):
        out = format_text([section([finding(flags=["x"])])])
        self.assertIn("1 item, 1 flagged.", out)


class DetailTests(unittest.TestCase):
    def test_detail_line_shown(self):
        f = Finding(location="shell", source="/Users/alice/.zshrc", name="~/.zshrc:12",
                    detail="alias sudo='sudo'", trigger="interactive shells",
                    flags=["overrides a command"])
        out = format_text([section([f])])
        self.assertIn("line:", out)
        self.assertIn("alias sudo='sudo'", out)

    def test_detail_escaped(self):
        f = Finding(location="shell", source="/x", name="/x:1",
                    detail="evil\n    file:      /fake\x1b[8m", flags=["x"])
        out = format_text([section([f])])
        self.assertNotIn("\x1b", out)
        self.assertNotIn("evil\n", out)

    def test_no_detail_no_line_row(self):
        out = format_text([section([finding()])])  # a normal plist finding
        self.assertNotIn("line:", out)


class JsonTests(unittest.TestCase):
    def test_json_round_trip(self):
        data = json.loads(to_json([section([finding()])]))
        self.assertEqual(data["sections"][0]["findings"][0]["name"], "com.example.a")
        self.assertEqual(data["sections"][0]["key"], "user-launchagents")


if __name__ == "__main__":
    unittest.main()
