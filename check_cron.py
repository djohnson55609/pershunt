"""Check cron and other scheduled jobs for persistence.

A cron job's command is just a shell command, so it's run through the same
line detectors as Lesson 3's shell files, plus cron-specific flags.
"""

import os
import subprocess
from collections import namedtuple
from typing import Callable, List, Optional, Tuple

from check_shell import TEMP_PREFIXES, analyze_line
from contents import digest, file_entries
from finding import Finding, Section
from permissions import writable_by_others

FLAG_REBOOT = "runs at every reboot"
FLAG_CMD_TEMP = "command runs from a temporary or shared folder"
FLAG_WRITABLE = "scheduled script is writable by other users"

_SPECIALS = {
    "@reboot": "at every reboot",
    "@hourly": "hourly",
    "@daily": "daily",
    "@midnight": "daily",
    "@weekly": "weekly",
    "@monthly": "monthly",
    "@yearly": "yearly",
    "@annually": "yearly",
}

# System cron locations, as module constants so tests can point them at temp
# paths (mirrors check_launchd's SYSTEM_*_DIR).
SYSTEM_CRONTAB = "/etc/crontab"
CRON_D_DIR = "/etc/cron.d"

# (directory, interval label). Patchable so tests can point at a temp dir.
# Empty/absent on current macOS; periodic was removed.
PERIODIC_DIRS = [
    ("/etc/periodic/daily", "daily"),
    ("/etc/periodic/weekly", "weekly"),
    ("/etc/periodic/monthly", "monthly"),
]

# A CronJob carries the schedule, the command, the 1-based line number, and
# (for /etc/crontab-style lines) the user the job runs as.
CronJob = namedtuple("CronJob", "schedule command lineno user")


def _is_env_line(line: str) -> bool:
    # NAME=value with no spaces in NAME: a crontab environment assignment.
    head = line.split("=", 1)[0]
    return "=" in line and head.strip().isidentifier()


def parse_crontab(text: str, has_user: bool = False) -> List[CronJob]:
    jobs = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or _is_env_line(line):
            continue
        if line.startswith("@"):
            # An @-special in /etc/crontab still has a user column before the
            # command: "@reboot root /path/cmd".
            parts = line.split(None, 2 if has_user else 1)
            schedule = parts[0]
            if has_user:
                user = parts[1] if len(parts) > 1 else None
                rest = parts[2] if len(parts) > 2 else ""
            else:
                user = None
                rest = parts[1] if len(parts) > 1 else ""
        else:
            # five time fields, then (optionally) a user, then the command
            fields = line.split(None, 6 if has_user else 5)
            need = 6 if has_user else 5
            if len(fields) <= need:
                continue  # not a complete job line
            schedule = " ".join(fields[:5])
            if has_user:
                user = fields[5]
                rest = fields[6] if len(fields) > 6 else ""
            else:
                user = None
                rest = fields[5]
        jobs.append(CronJob(schedule=schedule, command=rest.strip(),
                            lineno=lineno, user=user))
    return jobs


def schedule_words(schedule: str) -> str:
    return _SPECIALS.get(schedule, schedule)


def command_flags(command: str) -> List[str]:
    flags = list(analyze_line(command))  # reuse the shell-line detectors
    first = command.split(None, 1)[0] if command.split() else ""
    if os.path.isabs(first) and first.startswith(TEMP_PREFIXES):
        if FLAG_CMD_TEMP not in flags:
            flags.append(FLAG_CMD_TEMP)
    return flags


def run_crontab(args: List[str]) -> Tuple[int, str]:
    # A missing crontab binary, or one that hangs on a TCC/FDA prompt, must not
    # crash the whole report — this is the first check that shells out.
    try:
        result = subprocess.run(args, capture_output=True, text=True,
                                errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError):
        return 127, ""
    return result.returncode, result.stdout


def user_crontab_jobs(runner: Callable = run_crontab,
                      listed: Tuple[int, str] = None) -> List[CronJob]:
    rc, out = listed or runner(["crontab", "-l"])
    if rc != 0:
        return []  # no crontab for this user
    return parse_crontab(out)


def _job_finding(job: CronJob, source: str, runs_as: str,
                 name_base: str) -> Finding:
    flags = command_flags(job.command)
    if job.schedule == "@reboot":
        flags.append(FLAG_REBOOT)
    return Finding(location="cron", source=source,
                   name="{}:{}".format(name_base, job.lineno),
                   detail=job.command, trigger=schedule_words(job.schedule),
                   runs_as=runs_as, flags=flags)


CRON_EXPLANATION = (
    "Scheduled jobs. cron runs a command on a schedule, and @reboot runs one "
    "at every boot with no admin rights. On macOS cron is legacy: launchd "
    "(a LaunchDaemon's StartCalendarInterval) is preferred, and the periodic "
    "system has been removed. Windows: Scheduled Tasks. Linux: the same cron."
)


def cron_section(home: str, runner: Callable = None,
                 writable: Callable = None) -> Section:
    # Resolve at call time so a module-level patch takes effect in tests.
    runner = runner or run_crontab
    writable = writable or writable_by_others
    findings = []

    # The user's own crontab (one finding per job, flagged or not).
    rc, text = runner(["crontab", "-l"])
    for job in user_crontab_jobs(listed=(rc, text)):
        findings.append(_job_finding(job, "crontab (current user)", "user", "crontab"))

    # System crontab and drop-in dir (a 6th field names the user).
    for path in [SYSTEM_CRONTAB] + _dir_files(CRON_D_DIR):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for job in parse_crontab(text, has_user=True):
            findings.append(_job_finding(job, path, job.user or "root", path))

    # periodic scripts, only if the dirs still exist (removed on current macOS).
    for directory, interval in PERIODIC_DIRS:
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            if not os.path.isfile(path):
                continue
            flags = [FLAG_WRITABLE] if writable(path) else []
            findings.append(Finding(
                location="cron", source=path, name=path,
                trigger="periodic ({})".format(interval), runs_as="root",
                flags=flags))

    section = Section(key="cron", title="Cron and scheduled jobs",
                      explanation=CRON_EXPLANATION, findings=findings,
                      files=file_entries([SYSTEM_CRONTAB] + _dir_files(CRON_D_DIR)))
    if rc == 0:
        section.files.insert(0, {"path": "crontab (current user)",
                                 "fingerprint": digest(text)})
    elif rc != 1:  # 1 is "no crontab"; anything else means we don't know
        section.skipped = "crontab -l did not run (rc={})".format(rc)
    return section


def _dir_files(directory: str) -> List[str]:
    try:
        return [os.path.join(directory, n) for n in sorted(os.listdir(directory))]
    except OSError:
        return []
