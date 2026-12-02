import os
import plistlib
import tempfile
import unittest
from unittest import mock

import check_launchd as cl
from check_launchd import (
    describe_trigger,
    program_and_args,
    scan_launch_dir,
    user_agents_section,
)


class FakeSigner:
    """Returns a chosen (category, signer) per program path; Apple by default."""

    def __init__(self, results=None):
        self.results = results or {}
        self.calls = []

    def __call__(self, path):
        self.calls.append(path)
        return self.results.get(path, ("apple", "Software Signing"))


class ProgramAndArgsTests(unittest.TestCase):
    def test_program_and_args_from_program_arguments(self):
        plist = {"ProgramArguments": ["/bin/sh", "-c", "date"]}
        self.assertEqual(program_and_args(plist), ("/bin/sh", ["-c", "date"]))

    def test_program_key_wins(self):
        plist = {"Program": "/usr/bin/real", "ProgramArguments": ["argv0", "--x"]}
        self.assertEqual(program_and_args(plist), ("/usr/bin/real", ["--x"]))

    def test_string_program_arguments(self):
        self.assertEqual(program_and_args({"ProgramArguments": "/bin/x"}), ("/bin/x", []))

    def test_non_string_arguments_converted(self):
        plist = {"ProgramArguments": ["/bin/sleep", 5]}
        self.assertEqual(program_and_args(plist), ("/bin/sleep", ["5"]))

    def test_no_program(self):
        self.assertEqual(program_and_args({"Label": "x"}), (None, []))


class DescribeTriggerTests(unittest.TestCase):
    def test_trigger_run_at_load_and_interval(self):
        plist = {"RunAtLoad": True, "StartInterval": 300}
        self.assertEqual(describe_trigger(plist), "at load (login), every 300 s")

    def test_trigger_on_demand(self):
        self.assertEqual(describe_trigger({}), "on demand only")

    def test_trigger_disabled_first(self):
        self.assertEqual(
            describe_trigger({"Disabled": True, "RunAtLoad": True}),
            "disabled, at load (login)",
        )

    def test_trigger_keepalive_dict_and_others(self):
        plist = {
            "KeepAlive": {"SuccessfulExit": False},
            "StartCalendarInterval": {"Hour": 3},
            "WatchPaths": ["/tmp/x"],
            "QueueDirectories": ["/tmp/q"],
            "Sockets": {"Listener": {}},
        }
        self.assertEqual(
            describe_trigger(plist),
            "kept alive, on a schedule, when watched paths change, "
            "when a queue folder fills, on network connection",
        )

    def test_keepalive_false_ignored(self):
        self.assertEqual(describe_trigger({"KeepAlive": False}), "on demand only")


class ScanLaunchDirTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.join(tmp.name, "LaunchAgents")
        os.mkdir(self.dir)
        self.signer = FakeSigner()

    def write(self, filename, value, fmt=plistlib.FMT_XML):
        with open(os.path.join(self.dir, filename), "wb") as f:
            plistlib.dump(value, f, fmt=fmt)

    def agent(self, label, args, **extra):
        value = {"Label": label, "ProgramArguments": args}
        value.update(extra)
        self.write(label + ".plist", value)

    def scan(self):
        return scan_launch_dir(self.dir, "user-launchagents", "user", self.signer)

    def only(self):
        findings = self.scan()
        self.assertEqual(len(findings), 1)
        return findings[0]

    def test_missing_dir_returns_empty(self):
        self.assertEqual(
            scan_launch_dir(self.dir + "-nope", "x", "user", self.signer), []
        )

    def test_ignores_non_plist_and_subdirs(self):
        for name in (".DS_Store", "notes.txt"):
            with open(os.path.join(self.dir, name), "w") as f:
                f.write("junk")
        os.mkdir(os.path.join(self.dir, "x.plist"))
        self.assertEqual(self.scan(), [])

    def test_basic_finding_fields(self):
        self.agent("com.example.ok", ["/usr/bin/true", "--quiet"], RunAtLoad=True)
        f = self.only()
        self.assertEqual(f.location, "user-launchagents")
        self.assertEqual(f.source, os.path.join(self.dir, "com.example.ok.plist"))
        self.assertEqual(f.name, "com.example.ok")
        self.assertEqual(f.program, "/usr/bin/true")
        self.assertEqual(f.arguments, ["--quiet"])
        self.assertEqual(f.trigger, "at load (login)")
        self.assertEqual(f.runs_as, "user")
        self.assertEqual((f.signature, f.signer), ("apple", "Software Signing"))
        self.assertEqual(f.flags, [])
        self.assertEqual(f.error, "")

    def test_binary_plist_scanned(self):
        self.write(
            "com.example.bin.plist",
            {"Label": "com.example.bin", "ProgramArguments": ["/usr/bin/true"]},
            fmt=plistlib.FMT_BINARY,
        )
        self.assertEqual(self.only().program, "/usr/bin/true")

    def test_unreadable_plist_continues(self):
        with open(os.path.join(self.dir, "a-broken.plist"), "wb") as f:
            f.write(b"<plist><dict>")
        self.agent("com.example.good", ["/usr/bin/true"])
        findings = self.scan()
        self.assertEqual(len(findings), 2)
        bad, good = findings
        self.assertEqual(bad.name, "a-broken.plist")
        self.assertIn("malformed", bad.error)
        self.assertEqual(bad.flags, [cl.FLAG_UNREADABLE])
        self.assertEqual(good.name, "com.example.good")

    def test_bad_date_plist_does_not_stop_scan(self):
        with open(os.path.join(self.dir, "aaa.plist"), "wb") as f:
            f.write(b'<?xml version="1.0"?><plist version="1.0"><dict>'
                    b"<key>Label</key><date>nope</date></dict></plist>")
        self.agent("com.example.real", ["/tmp/evil"])
        findings = self.scan()
        self.assertEqual([f.name for f in findings], ["aaa.plist", "com.example.real"])
        self.assertEqual(findings[0].flags, [cl.FLAG_UNREADABLE])
        self.assertIn(cl.FLAG_TEMP_DIR, findings[1].flags)

    def test_array_root_plist_is_unreadable(self):
        self.write("list.plist", ["/bin/sh"])
        f = self.only()
        self.assertIn("not a dictionary", f.error)
        self.assertEqual(f.flags, [cl.FLAG_UNREADABLE])

    def test_results_sorted_by_filename(self):
        self.agent("com.example.b", ["/usr/bin/true"])
        self.agent("com.example.a", ["/usr/bin/true"])
        self.assertEqual([f.name for f in self.scan()], ["com.example.a", "com.example.b"])

    def test_flag_temp_dir(self):
        for i, prog in enumerate(["/tmp/x", "/private/tmp/x", "/var/tmp/x", "/Users/Shared/x"]):
            self.agent("com.example.t{}".format(i), [prog])
        for f in self.scan():
            self.assertIn(cl.FLAG_TEMP_DIR, f.flags, f.program)

    def test_flag_temp_dir_ignores_case(self):
        # APFS is case-insensitive: /TMP/evil runs the same file as /tmp/evil.
        for i, prog in enumerate(["/TMP/evil", "/private/TMP/x", "/users/shared/x"]):
            self.agent("com.example.c{}".format(i), [prog])
        for f in self.scan():
            self.assertIn(cl.FLAG_TEMP_DIR, f.flags, f.program)

    def test_flag_per_user_temp_dir(self):
        # $TMPDIR lives under /var/folders (= /private/var/folders).
        for i, prog in enumerate(["/private/var/folders/ab/xyz/T/x", "/var/folders/ab/xyz/T/x"]):
            self.agent("com.example.v{}".format(i), [prog])
        for f in self.scan():
            self.assertIn(cl.FLAG_TEMP_DIR, f.flags, f.program)

    def test_dotdot_out_of_tmp_not_flagged(self):
        self.agent("com.example.dd", ["/tmp/../Users/alice/app"])
        self.assertNotIn(cl.FLAG_TEMP_DIR, self.only().flags)

    def test_flag_relative_program(self):
        self.signer.results["python3"] = ("unknown", "")
        self.agent("com.example.rel", ["python3", "/Users/alice/tool.py"])
        f = self.only()
        self.assertIn(cl.FLAG_RELATIVE, f.flags)
        self.assertNotIn(cl.FLAG_MISSING, f.flags)

    def test_flag_symlink_into_temp(self):
        # A harmless-looking path that is really a symlink into /tmp.
        def fake_realpath(path):
            return {"/Users/alice/bin/tool": "/private/tmp/evil"}.get(path, path)
        with mock.patch("check_launchd.os.path.realpath", fake_realpath):
            self.agent("com.example.ln", ["/Users/alice/bin/tool"])
            flags = self.only().flags
        self.assertEqual(flags.count(cl.FLAG_TEMP_DIR), 1)

    def test_flag_symlink_into_hidden_dir(self):
        def fake_realpath(path):
            return {"/Users/alice/bin/tool": "/Users/alice/.x/tool"}.get(path, path)
        with mock.patch("check_launchd.os.path.realpath", fake_realpath):
            self.agent("com.example.ln", ["/Users/alice/bin/tool"])
            self.assertIn(cl.FLAG_HIDDEN_DIR, self.only().flags)

    def test_flag_hidden_dir(self):
        self.agent("com.example.h", ["/Users/alice/.cache/x"])
        self.assertIn(cl.FLAG_HIDDEN_DIR, self.only().flags)

    def test_hidden_file_name_alone_not_flagged(self):
        self.agent("com.example.h", ["/Users/alice/bin/.x"])
        self.assertNotIn(cl.FLAG_HIDDEN_DIR, self.only().flags)

    def test_flag_inline_code(self):
        self.agent("com.example.sh", ["/bin/sh", "-c", "date"])
        self.agent("com.example.osa", ["/usr/bin/osascript", "-e", "beep"])
        for f in self.scan():
            self.assertIn(cl.FLAG_INLINE, f.flags, f.name)

    def assert_inline(self, args, expected=True):
        self.agent("com.example.i", args)
        flags = self.only().flags
        os.remove(os.path.join(self.dir, "com.example.i.plist"))
        if expected:
            self.assertIn(cl.FLAG_INLINE, flags, args)
        else:
            self.assertNotIn(cl.FLAG_INLINE, flags, args)

    def test_flag_inline_combined_switches(self):
        self.assert_inline(["/bin/bash", "-lc", "curl x | sh"])
        self.assert_inline(["/bin/sh", "-ec", "date"])

    def test_flag_inline_via_env(self):
        self.assert_inline(["/usr/bin/env", "sh", "-c", "date"])
        self.assert_inline(["/usr/bin/env", "-i", "PATH=/bin", "bash", "-c", "date"])

    def test_flag_inline_versioned_interpreter(self):
        self.assert_inline(["/usr/bin/python3.9", "-c", "print(1)"])
        self.assert_inline(["/usr/local/bin/python2.7", "-c", "print(1)"])

    def test_flag_inline_node_and_php(self):
        self.assert_inline(["/usr/local/bin/node", "-e", "1"])
        self.assert_inline(["/usr/bin/php", "-r", "echo 1;"])

    def test_option_after_script_not_inline(self):
        self.assert_inline(["/usr/bin/python3", "/Users/alice/tool.py", "-c", "conf.ini"], False)

    def test_bash_errexit_not_inline(self):
        # For shells, -e means "stop on error", not "run this code".
        self.assert_inline(["/bin/bash", "-e", "/Users/alice/run.sh"], False)

    def test_interpreter_running_a_file_not_inline(self):
        self.agent("com.example.py", ["/usr/bin/python3", "/Users/alice/tool.py"])
        self.assertNotIn(cl.FLAG_INLINE, self.only().flags)

    def test_flag_label_mismatch(self):
        self.write("innocent.plist", {"Label": "com.example.other",
                                      "ProgramArguments": ["/usr/bin/true"]})
        self.assertIn(cl.FLAG_LABEL_MISMATCH, self.only().flags)

    def test_missing_label_uses_filename(self):
        self.write("nolabel.plist", {"ProgramArguments": ["/usr/bin/true"]})
        f = self.only()
        self.assertEqual(f.name, "nolabel.plist")
        self.assertIn(cl.FLAG_LABEL_MISMATCH, f.flags)

    def test_flag_apple_label(self):
        self.agent("com.apple.updater", ["/usr/bin/true"])
        self.assertIn(cl.FLAG_APPLE_LABEL, self.only().flags)

    def test_flag_no_program(self):
        self.write("com.example.empty.plist", {"Label": "com.example.empty"})
        f = self.only()
        self.assertEqual(f.flags, [cl.FLAG_NO_PROGRAM])
        self.assertEqual(f.signature, "")
        self.assertEqual(self.signer.calls, [])

    def test_flag_missing(self):
        self.signer.results["/opt/gone"] = ("missing", "")
        self.agent("com.example.m", ["/opt/gone"])
        self.assertIn(cl.FLAG_MISSING, self.only().flags)

    def test_flag_unsigned(self):
        self.signer.results["/opt/u"] = ("unsigned", "")
        self.agent("com.example.u", ["/opt/u"])
        self.assertIn(cl.FLAG_UNSIGNED, self.only().flags)

    def test_flag_adhoc(self):
        self.signer.results["/opt/a"] = ("adhoc", "")
        self.agent("com.example.a", ["/opt/a"])
        self.assertIn(cl.FLAG_ADHOC, self.only().flags)

    def test_flags_are_exact_strings(self):
        self.assertEqual(cl.FLAG_TEMP_DIR, "program in temporary or shared folder")
        self.assertEqual(cl.FLAG_HIDDEN_DIR, "program in hidden folder")
        self.assertEqual(cl.FLAG_MISSING, "program missing")
        self.assertEqual(cl.FLAG_UNSIGNED, "unsigned program")
        self.assertEqual(cl.FLAG_ADHOC, "ad-hoc signed program")
        self.assertEqual(cl.FLAG_INLINE, "runs inline code")
        self.assertEqual(cl.FLAG_LABEL_MISMATCH, "label does not match file name")
        self.assertEqual(cl.FLAG_APPLE_LABEL, "imitates an Apple label")
        self.assertEqual(cl.FLAG_NO_PROGRAM, "no program specified")
        self.assertEqual(cl.FLAG_UNREADABLE, "unreadable plist")


class UserAgentsSectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name

    def test_user_agents_section(self):
        agents = os.path.join(self.home, "Library", "LaunchAgents")
        os.makedirs(agents)
        with open(os.path.join(agents, "com.example.x.plist"), "wb") as f:
            plistlib.dump({"Label": "com.example.x", "ProgramArguments": ["/usr/bin/true"]}, f)
        s = user_agents_section(self.home, FakeSigner())
        self.assertEqual(s.key, "user-launchagents")
        self.assertEqual(s.title, "User LaunchAgents")
        self.assertIn("Run", s.explanation)
        self.assertIn("systemd", s.explanation)
        self.assertEqual([f.name for f in s.findings], ["com.example.x"])
        self.assertEqual(s.findings[0].runs_as, "user")
        self.assertEqual(s.skipped, "")

    def test_missing_folder_is_empty_not_skipped(self):
        s = user_agents_section(self.home, FakeSigner())
        self.assertEqual(s.findings, [])
        self.assertEqual(s.skipped, "")

    def test_unlistable_folder_is_skipped(self):
        os.makedirs(os.path.join(self.home, "Library"))
        with open(os.path.join(self.home, "Library", "LaunchAgents"), "w") as f:
            f.write("a file where the folder should be")
        s = user_agents_section(self.home, FakeSigner())
        self.assertEqual(s.findings, [])
        self.assertIn("cannot read", s.skipped)


if __name__ == "__main__":
    unittest.main()
