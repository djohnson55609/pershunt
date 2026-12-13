import os
import plistlib
import tempfile
import unittest
from unittest import mock

import check_launchd as cl
from check_launchd import (
    describe_trigger,
    launchd_sections,
    program_and_args,
    scan_launch_dir,
    system_agents_section,
    system_daemons_section,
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

    def test_deeply_nested_label_does_not_hide_other_items(self):
        # Any user process can drop this file; it must not take the scan down.
        with open(os.path.join(self.dir, "aaa.plist"), "wb") as f:
            f.write(b'<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key>'
                    + b"<array>" * 3000 + b"</array>" * 3000 + b"</dict></plist>")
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


class FakeWritable:
    """Returns True for paths in `writable_paths`, like writable_by_non_root."""

    def __init__(self, writable_paths=()):
        self.writable_paths = set(writable_paths)

    def __call__(self, path):
        return path in self.writable_paths


class SystemDaemonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def write(self, filename, value):
        path = os.path.join(self.dir, filename)
        with open(path, "wb") as f:
            plistlib.dump(value, f)
        return path

    def daemon(self, label="com.example.d", program="/usr/sbin/tool",
               writable=None, check_labels=True, **extra):
        value = {"Label": label, "ProgramArguments": [program]}
        value.update(extra)
        self.write(label + ".plist", value)
        findings = scan_launch_dir(self.dir, "system-launchdaemons", "root",
                                   FakeSigner(), check_labels=check_labels,
                                   writable=writable or FakeWritable())
        self.assertEqual(len(findings), 1)
        return findings[0]

    def test_daemon_defaults_to_root(self):
        self.assertEqual(self.daemon().runs_as, "root")

    def test_username_overrides_runs_as(self):
        f = self.daemon(UserName="_spotlight")
        self.assertEqual(f.runs_as, "_spotlight")

    def test_username_non_string(self):
        f = self.daemon(UserName=0)
        self.assertEqual(f.runs_as, "0")

    def test_writable_flag_when_root_and_plist_writable(self):
        plist = os.path.join(self.dir, "com.example.d.plist")
        f = self.daemon(writable=FakeWritable([plist]))
        self.assertIn(cl.FLAG_WRITABLE_NONROOT, f.flags)

    def test_writable_flag_when_root_and_program_writable(self):
        f = self.daemon(program="/usr/local/bin/x",
                        writable=FakeWritable(["/usr/local/bin/x"]))
        self.assertIn(cl.FLAG_WRITABLE_NONROOT, f.flags)

    def test_no_writable_flag_for_safe_daemon(self):
        self.assertNotIn(cl.FLAG_WRITABLE_NONROOT, self.daemon().flags)

    def test_writable_flag_follows_interpreter_script_argument(self):
        # The real Lesson 2 case: program is /bin/sh (root-owned, Apple), and
        # the user-writable thing is the SCRIPT it runs, passed as an argument.
        # Only the script is "writable" here, so the flag must come from the
        # argument, not from the plist or /bin/sh.
        script = os.path.join(self.dir, "rootjob.sh")
        with open(script, "w") as f:
            f.write("#!/bin/sh\necho hi\n")
        self.write("com.example.d.plist",
                   {"Label": "com.example.d",
                    "ProgramArguments": ["/bin/sh", script]})
        findings = scan_launch_dir(self.dir, "system-launchdaemons", "root",
                                   FakeSigner(), writable=FakeWritable([script]))
        self.assertIn(cl.FLAG_WRITABLE_NONROOT, findings[0].flags)

    def test_default_writable_check_is_parent_aware(self):
        # The writable check wired into the scanner must be the parent-dir-aware
        # one, so a safe file in a user-writable folder is still caught.
        import inspect
        import permissions
        for fn in (cl._finding_from_plist, cl.scan_launch_dir):
            default = inspect.signature(fn).parameters["writable"].default
            self.assertIs(default, permissions.replaceable_by_non_root)

    def test_daemon_run_at_load_says_boot(self):
        f = self.daemon(RunAtLoad=True)
        self.assertIn("at load (boot)", f.trigger)
        self.assertNotIn("login", f.trigger)

    def test_no_writable_flag_for_inline_code_arg(self):
        # `/bin/sh -c "code"` has no file argument to be writable.
        f = self.daemon(program="/bin/sh")
        # rebuild with an inline arg
        self.write("com.example.i.plist",
                   {"Label": "com.example.i", "ProgramArguments": ["/bin/sh", "-c", "date"]})
        findings = scan_launch_dir(self.dir, "x", "root", FakeSigner(),
                                   writable=FakeWritable())
        got = [f for f in findings if f.name == "com.example.i"][0]
        self.assertNotIn(cl.FLAG_WRITABLE_NONROOT, got.flags)

    def test_writable_flag_only_when_root(self):
        plist = os.path.join(self.dir, "com.example.d.plist")
        f = self.daemon(UserName="_spotlight", writable=FakeWritable([plist]))
        self.assertNotIn(cl.FLAG_WRITABLE_NONROOT, f.flags)

    def test_writable_skips_relative_or_missing_program(self):
        # Relative program: writable must be called on the plist only, never
        # on a bare name (which os.stat would resolve against the cwd).
        calls = []
        def record(path):
            calls.append(path)
            return False
        self.write("com.example.d.plist",
                   {"Label": "com.example.d", "ProgramArguments": ["true"]})
        scan_launch_dir(self.dir, "system-launchdaemons", "root", FakeSigner(),
                        writable=record)
        self.assertEqual(calls, [os.path.join(self.dir, "com.example.d.plist")])

    def label_mismatch_finding(self, check_labels):
        # File name deliberately != label + ".plist", and an Apple-style label,
        # so both label flags are in play.
        self.write("renamed.plist",
                   {"Label": "com.apple.whatever", "ProgramArguments": ["/tmp/evil"]})
        findings = scan_launch_dir(self.dir, "x", "root", FakeSigner(),
                                   check_labels=check_labels, writable=FakeWritable())
        return findings[0]

    def test_system_library_suppresses_only_label_flags(self):
        f = self.label_mismatch_finding(check_labels=False)
        self.assertNotIn(cl.FLAG_LABEL_MISMATCH, f.flags)
        self.assertNotIn(cl.FLAG_APPLE_LABEL, f.flags)
        self.assertIn(cl.FLAG_TEMP_DIR, f.flags)  # other flags still apply

    def test_library_still_flags_labels(self):
        f = self.label_mismatch_finding(check_labels=True)
        self.assertIn(cl.FLAG_LABEL_MISMATCH, f.flags)
        self.assertIn(cl.FLAG_APPLE_LABEL, f.flags)

    def test_program_key_only(self):
        self.write("com.example.p.plist",
                   {"Label": "com.example.p", "Program": "/usr/sbin/tool"})
        findings = scan_launch_dir(self.dir, "x", "root", FakeSigner(),
                                   writable=FakeWritable())
        self.assertEqual(findings[0].program, "/usr/sbin/tool")

    def test_no_program_no_crash(self):
        self.write("com.example.s.plist",
                   {"Label": "com.example.s", "Sockets": {"L": {}},
                    "MachServices": {"com.example.s": True}})
        f = scan_launch_dir(self.dir, "x", "root", FakeSigner(),
                            writable=FakeWritable())[0]
        self.assertIn(cl.FLAG_NO_PROGRAM, f.flags)
        self.assertNotIn(cl.FLAG_WRITABLE_NONROOT, f.flags)


class LaunchdSectionsTests(unittest.TestCase):
    def test_launchd_sections_default(self):
        keys = [s.key for s in launchd_sections("/Users/alice", FakeSigner())]
        self.assertEqual(keys, ["user-launchagents", "system-launchagents",
                                "system-launchdaemons"])

    def test_launchd_sections_include_system(self):
        keys = [s.key for s in launchd_sections("/Users/alice", FakeSigner(),
                                                include_system=True)]
        self.assertEqual(keys, ["user-launchagents", "system-launchagents",
                                "system-launchdaemons",
                                "system-library-launchagents",
                                "system-library-launchdaemons"])

    def test_system_daemons_section_identity(self):
        s = system_daemons_section(FakeSigner())
        self.assertEqual((s.key, s.title), ("system-launchdaemons", "System LaunchDaemons"))
        self.assertIn("root", s.explanation)
        self.assertIn("service", s.explanation)

    def test_system_agents_section_identity(self):
        s = system_agents_section(FakeSigner())
        self.assertEqual(s.key, "system-launchagents")
        self.assertIn("HKLM", s.explanation)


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
