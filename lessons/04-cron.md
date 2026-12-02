# Lesson 4 — Cron and scheduled jobs

You know **cron** from Linux: a line with a schedule and a command, run on that
schedule. It works on macOS too — but it's the *old* way here, and that's part
of the lesson.

## 1. cron on macOS today

The pieces are the familiar ones:

- `crontab -e` edits your personal crontab; `crontab -l` prints it.
- Your crontab isn't a file you edit directly — it's stored for you in
  `/var/at/tabs/<user>` (owned by root, mode `700`), which is why you can read
  *your own* with `crontab -l` but not another user's without `sudo`.
- `/etc/crontab` and `/etc/cron.d/*` hold **system** cron jobs (none by default
  on macOS).

Two macOS-specific truths:

- **launchd is Apple's preferred scheduler.** A `StartCalendarInterval` or
  `StartInterval` in a LaunchDaemon (Lesson 2) is the modern way to schedule
  work. cron still runs (`/usr/sbin/cron`, loaded by
  `com.vix.cron.plist`), but it's legacy.
- **cron now needs Full Disk Access.** Because crontabs live in a protected
  location, the cron daemon (and sometimes the `crontab` command) needs FDA to
  work. If you get a permission prompt in the lab, that's this friction — it's
  real, and it's one reason attackers on mac prefer LaunchAgents.

| | macOS | Windows | Linux |
|---|-------|---------|-------|
| scheduler | cron (legacy) / launchd | Task Scheduler | cron / systemd timers |
| edit | `crontab -e` | `schtasks` | `crontab -e` |

## 2. Reading a cron line

A normal user crontab line has five time fields then the command:

```
#  min  hour  day-of-month  month  day-of-week   command
   30   2     *             *      *             /usr/bin/backup.sh
```

`/etc/crontab` and `/etc/cron.d` lines add a **sixth field before the
command: the user to run as** — so a line there can say "run this as root".

And there are shortcuts that replace the five fields:

| Shortcut | Runs |
|----------|------|
| `@reboot` | once, at every boot |
| `@hourly` / `@daily` / `@weekly` / `@monthly` | on that interval |

`@reboot` is the one attackers love: it's persistence across restarts, in one
short line, as you, with no admin and no plist.

## 3. What happened to periodic

Older macOS had a **`periodic`** system — maintenance scripts in
`/etc/periodic/{daily,weekly,monthly}`, driven by `periodic.conf` and launched
by launchd. A world-writable script in one of those folders would run as root.

**This macOS has removed it.** Check:

```bash
ls /etc/periodic
```

You'll get "No such file or directory". There's nothing to lab here. `pershunt`
still *checks* those folders in case you run it on an older Mac or someone
recreates them — but on your machine they simply aren't there. (This is the
same lesson as Apple's `path_helper` and the missing `periodic.conf`: the tool
must match the system in front of it, not the one a guide assumed.)

## 4. Lab — add a cron job, read it, remove it

No `sudo`: this is your own crontab, which is currently empty. The entry you
add is **inert** — `@reboot` only fires at boot, and you remove it before any
reboot — so nothing runs.

### 4.1 Back up whatever you have (nothing, right now)

```bash
crontab -l > ~/cron.pershunt-bak 2>/dev/null; echo "backed up (may be empty)"
```

### 4.2 Add one marked entry

```bash
(crontab -l 2>/dev/null; echo '@reboot /tmp/pershunt-demo  # pershunt-lab') | crontab -
```

If macOS prompts for Full Disk Access here, that's the cron deprecation
friction from section 1. You can grant Terminal FDA in System Settings →
Privacy & Security → Full Disk Access, or just read along — the point is to
*see* the entry, which the next command does.

### 4.3 Read it the way the tool will

```bash
crontab -l
```

You should see your `@reboot /tmp/pershunt-demo  # pershunt-lab` line. Name the
two risks yourself:

- **`@reboot`** — it runs again at every boot. That's persistence.
- **`/tmp/pershunt-demo`** — the program lives in a world-writable temp folder,
  so anyone could drop a `/tmp/pershunt-demo` for it to run.

You'll build the check that flags both, and run it against exactly this kind of
entry, by the end of the lesson.

### 4.4 Remove it

You had no crontab before, so remove it entirely:

```bash
crontab -r
```

Confirm it's gone (this should say "no crontab for ..."), then drop the backup:

```bash
crontab -l; rm ~/cron.pershunt-bak
```

## 5. Check yourself

1. What does `@reboot` do, and why is it attractive for persistence?
2. A line in `/etc/crontab` has six fields before the command instead of five.
   What is the extra field?
3. Why is launchd, not cron, the usual choice on macOS — for both Apple and
   attackers?
4. Where is your crontab actually stored, and why can't you read another
   user's with `crontab -l`?
5. What happened to the `periodic` system on current macOS, and how should a
   scanner treat its folders?
