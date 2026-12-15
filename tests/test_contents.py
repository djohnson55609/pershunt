import os
import plistlib
import tempfile
import unittest
from unittest import mock

import check_launchd as cl
import contents
from check_cron import cron_section
from check_shell import shell_section


def signer(path):
    return "apple", "Software Signing"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path


class LaunchFingerprintTests(Base):
    def agent(self, args, **extra):
        plist = dict(Label="com.x", ProgramArguments=args, **extra)
        self.write("com.x.plist", plistlib.dumps(plist))

    def fingerprint(self):
        return cl.scan_launch_dir(self.dir, "user-launchagents", "user", signer)[0].fingerprint

    def test_script_contents_are_covered(self):
        script = self.write("x.sh", b"echo ok\n")
        self.agent(["/bin/sh", script])
        before = self.fingerprint()
        self.assertTrue(before)
        self.assertEqual(before, self.fingerprint())
        self.write("x.sh", b"echo evil\n")
        self.assertNotEqual(before, self.fingerprint())

    def test_plist_settings_and_argument_boundaries_are_covered(self):
        seen = set()
        for args, extra in ((["/bin/sh", "-c", "echo", "a;b"], {}),
                            (["/bin/sh", "-c", "echo a;b"], {}),
                            (["/bin/sh", "-c", "echo a;b "], {}),
                            (["/bin/sh", "-c", "echo a;b"],
                             {"EnvironmentVariables": {"BASH_ENV": "/tmp/e"}})):
            self.agent(args, **extra)
            seen.add(self.fingerprint())
        self.assertEqual(len(seen), 4)

    def test_refused_plist_is_reported_not_dropped(self):
        # Simulated, so it also runs as root, which ignores chmod.
        self.agent(["/usr/bin/true"])
        real_stat = os.stat

        def refuse_plists(path, *args, **kwargs):
            if str(path).endswith(".plist"):
                raise PermissionError(13, "Permission denied")
            return real_stat(path, *args, **kwargs)

        with mock.patch.object(os, "stat", refuse_plists):
            findings = cl.scan_launch_dir(self.dir, "user-launchagents", "user", signer)
        self.assertEqual([f.flags for f in findings], [[cl.FLAG_UNREADABLE]])

    @unittest.skipIf(os.geteuid() == 0, "root ignores chmod")
    def test_folder_that_cannot_be_searched_is_not_reported_empty(self):
        self.agent(["/usr/bin/true"])
        os.chmod(self.dir, 0o600)
        self.addCleanup(os.chmod, self.dir, 0o700)
        findings = cl.scan_launch_dir(self.dir, "user-launchagents", "user", signer)
        self.assertEqual([f.flags for f in findings], [[cl.FLAG_UNREADABLE]])

    def test_a_fifo_does_not_hang_the_digest(self):
        path = os.path.join(self.dir, "pipe")
        os.mkfifo(path)
        self.assertEqual(contents.file_digest(path), "not a regular file")


class StartupFileTests(Base):
    def test_every_shell_file_is_listed_with_its_contents(self):
        self.write(".zshrc", b"alias ll='ls -l'\n")

        def mine():
            return [f for f in shell_section(self.dir).files if f["path"].startswith(self.dir)]

        before = mine()
        self.assertEqual([os.path.basename(f["path"]) for f in before], [".zshrc"])
        self.write(".zshrc", b"alias ll='ls -l'\nsource ~/.cache/x\n")
        self.assertNotEqual(before, mine())

    def test_crontab_is_listed_with_its_contents(self):
        section = cron_section(self.dir, runner=lambda a: (0, "* * * * * /a\n"))
        self.assertIn("crontab (current user)", [f["path"] for f in section.files])
        self.assertEqual(section.skipped, "")

    def test_crontab_that_could_not_run_is_skipped_not_empty(self):
        self.assertIn("crontab", cron_section(self.dir, runner=lambda a: (127, "")).skipped)
        self.assertEqual(cron_section(self.dir, runner=lambda a: (1, "")).skipped, "")


if __name__ == "__main__":
    unittest.main()


class HostileFileTests(Base):
    def test_a_huge_file_is_not_read_but_changes_still_show(self):
        path = self.write("big", b"")
        os.truncate(path, contents.MAX_HASHED + 1)
        before = contents.file_digest(path)
        self.assertTrue(before.startswith("large "), before)
        os.truncate(path, contents.MAX_HASHED + 2)
        self.assertNotEqual(before, contents.file_digest(path))

    def test_a_fifo_as_a_shell_file_does_not_hang_the_scan(self):
        os.mkfifo(os.path.join(self.dir, ".zshrc"))
        found = [f for f in shell_section(self.dir).findings if f.source.startswith(self.dir)]
        self.assertTrue(found and found[0].error)

    def test_an_oversized_plist_is_reported_not_loaded(self):
        path = self.write("com.big.plist", b"<?xml")
        os.truncate(path, 1 << 34)
        found = cl.scan_launch_dir(self.dir, "user-launchagents", "user", signer)
        self.assertIn("too large", found[0].error)
