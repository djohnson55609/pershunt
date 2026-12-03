import io
import json
import os
import plistlib
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace

import pershunt
from pershunt import main, real_home


def fake_signer(path):
    return ("apple", "Software Signing")


class RealHomeTests(unittest.TestCase):
    def test_real_home_normal_user(self):
        self.assertEqual(real_home(environ={}, euid=501),
                         os.path.expanduser("~"))

    def test_real_home_under_sudo(self):
        lookup = lambda name: SimpleNamespace(pw_dir="/Users/" + name)
        home = real_home(environ={"SUDO_USER": "alice"}, euid=0, getpwnam=lookup)
        self.assertEqual(home, "/Users/alice")

    def test_real_home_root_without_sudo_user(self):
        self.assertEqual(real_home(environ={}, euid=0), os.path.expanduser("~"))

    def test_sudo_user_ignored_when_not_root(self):
        lookup = lambda name: SimpleNamespace(pw_dir="/Users/" + name)
        home = real_home(environ={"SUDO_USER": "alice"}, euid=501, getpwnam=lookup)
        self.assertEqual(home, os.path.expanduser("~"))


class MainTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        agents = os.path.join(self.home, "Library", "LaunchAgents")
        os.makedirs(agents)
        with open(os.path.join(agents, "com.example.x.plist"), "wb") as f:
            plistlib.dump({"Label": "com.example.x",
                           "ProgramArguments": ["/usr/bin/true"]}, f)
        # Isolate the real system launchd dirs so these tests don't see
        # whatever daemons happen to be installed on the machine.
        import check_launchd
        empty = os.path.join(self.home, "empty")
        os.makedirs(empty)
        for attr in ("SYSTEM_AGENTS_DIR", "SYSTEM_DAEMONS_DIR",
                     "SYSTEM_LIBRARY_AGENTS_DIR", "SYSTEM_LIBRARY_DAEMONS_DIR"):
            p = mock.patch.object(check_launchd, attr, empty)
            p.start()
            self.addCleanup(p.stop)
        # Isolate the cron check too: no real `crontab -l`, no real /etc or
        # periodic files. Otherwise these tests depend on the machine's cron
        # state and error where `crontab` isn't on PATH.
        import check_cron
        import check_btm
        patches = [
            mock.patch.object(check_cron, "run_crontab", lambda args: (1, "")),
            mock.patch.object(check_cron, "SYSTEM_CRONTAB", os.path.join(empty, "crontab")),
            mock.patch.object(check_cron, "CRON_D_DIR", os.path.join(empty, "cron.d")),
            mock.patch.object(check_cron, "PERIODIC_DIRS", []),
            mock.patch.object(check_btm, "run_dumpbtm", lambda args: (127, "")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def run_main(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(list(argv), home=self.home, signer=fake_signer)
        return code, out.getvalue()

    def snap_path(self):
        return os.path.join(self.home, "snap.json")

    def add_agent(self, label):
        agents = os.path.join(self.home, "Library", "LaunchAgents")
        with open(os.path.join(agents, label + ".plist"), "wb") as f:
            plistlib.dump({"Label": label, "ProgramArguments": ["/usr/bin/true"]}, f)

    def test_save_snapshot_writes_file(self):
        path = self.snap_path()
        code, out = self.run_main("--only", "launchd", "--save-snapshot", path)
        self.assertEqual(code, 0)
        self.assertIn("Saved snapshot", out)
        with open(path) as f:
            json.load(f)  # valid JSON

    def test_save_then_diff_scoped(self):
        path = self.snap_path()
        self.run_main("--only", "launchd", "--save-snapshot", path)
        code, out = self.run_main("--only", "launchd", "--diff", path)
        self.assertEqual(code, 0)
        self.assertIn("No changes.", out)

    def test_diff_reports_added(self):
        path = self.snap_path()
        self.run_main("--only", "launchd", "--save-snapshot", path)
        self.add_agent("com.example.new")
        code, out = self.run_main("--only", "launchd", "--diff", path)
        self.assertEqual(code, 0)
        self.assertIn("Added", out)
        self.assertIn("com.example.new", out)

    def test_diff_missing_file_exits(self):
        code, out = self.run_main("--only", "launchd", "--diff",
                                  os.path.join(self.home, "nope.json"))
        self.assertEqual(code, 1)
        self.assertIn("cannot read snapshot", out)

    def test_save_bad_path_exits_cleanly(self):
        code, out = self.run_main("--only", "launchd", "--save-snapshot",
                                  os.path.join(self.home, "no", "such", "dir", "s.json"))
        self.assertEqual(code, 1)
        self.assertIn("cannot write snapshot", out)

    def test_save_and_diff_mutually_exclusive(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_main("--save-snapshot", "a", "--diff", "b")

    def test_main_default_prints_report(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("com.example.x", out)
        self.assertIn("systemd", out)  # explanation shown by default
        self.assertIn("1 item, 0 flagged.", out)

    def test_main_brief(self):
        code, out = self.run_main("--brief")
        self.assertEqual(code, 0)
        self.assertIn("com.example.x", out)
        self.assertNotIn("systemd", out)

    def test_main_json(self):
        code, out = self.run_main("--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        names = [f["name"] for s in data["sections"] for f in s["findings"]]
        self.assertIn("com.example.x", names)

    def test_main_only_launchd(self):
        code, out = self.run_main("--only", "launchd")
        self.assertEqual(code, 0)
        self.assertIn("User LaunchAgents", out)

    def test_main_bad_only_exits(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            self.run_main("--only", "nope")
        self.assertEqual(ctx.exception.code, 2)

    def test_checks_registry(self):
        self.assertEqual(sorted(pershunt.CHECKS), ["btm", "cron", "launchd", "shell"])

    def test_only_btm_runs_btm(self):
        code, out = self.run_main("--only", "btm")
        self.assertEqual(code, 0)
        self.assertIn("Login Items and background items", out)
        self.assertNotIn("User LaunchAgents", out)
        self.assertNotIn("Cron and scheduled jobs", out)

    def test_only_shell_runs_shell(self):
        code, out = self.run_main("--only", "shell")
        self.assertEqual(code, 0)
        self.assertIn("Shell startup files", out)
        self.assertNotIn("User LaunchAgents", out)

    def test_only_cron_runs_cron(self):
        code, out = self.run_main("--only", "cron")
        self.assertEqual(code, 0)
        self.assertIn("Cron and scheduled jobs", out)
        self.assertNotIn("User LaunchAgents", out)
        self.assertNotIn("Shell startup files", out)

    def section_keys(self, *argv):
        # Drive main with a stub check so we see which sections it assembles,
        # without depending on the real /Library or /System folders.
        captured = {}

        def stub(home, signer, include_system):
            from finding import Section
            keys = ["user-launchagents", "system-launchagents", "system-launchdaemons"]
            if include_system:
                keys += ["system-library-launchagents", "system-library-launchdaemons"]
            captured["keys"] = keys
            return [Section(k, k, "", []) for k in keys]

        import io
        from contextlib import redirect_stdout
        old = pershunt.CHECKS.copy()
        pershunt.CHECKS["launchd"] = stub
        self.addCleanup(lambda: pershunt.CHECKS.update(old))
        with redirect_stdout(io.StringIO()):
            pershunt.main(list(argv), home=self.home, signer=fake_signer)
        return captured["keys"]

    def test_default_excludes_system(self):
        self.assertEqual(self.section_keys(),
                         ["user-launchagents", "system-launchagents",
                          "system-launchdaemons"])

    def test_include_system_adds_sections(self):
        self.assertEqual(len(self.section_keys("--include-system")), 5)

    def test_only_launchd_include_system_composes(self):
        self.assertEqual(len(self.section_keys("--only", "launchd", "--include-system")), 5)


if __name__ == "__main__":
    unittest.main()
