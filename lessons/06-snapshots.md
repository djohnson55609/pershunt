# Lesson 6 — Snapshots and diff

The first five lessons each taught pershunt to *find* things. This last one
teaches it to notice what **changed**. A single scan tells you what's set to
run right now; a baseline plus a later scan tells you what appeared, vanished,
or was altered since — and a *new* thing at startup you didn't install is the
clearest persistence signal there is.

## 1. Why a baseline

On a healthy machine, most of what pershunt reports is legitimate and stable:
the same handful of LaunchAgents, the same login items, week after week. Your
eyes glaze over a list that never changes, and that's exactly where a single
malicious entry hides.

The fix is to record a **baseline** when you trust the machine, then compare
later runs against it. Anything new stands out immediately. This is the macOS
version of what Autoruns does with its "compare" feature on Windows, or what
AIDE / Tripwire do with a signed baseline on Linux.

## 2. What "the same" and "changed" mean

To compare two runs, pershunt needs to decide when a finding in run B is *the
same thing* as one in run A. It uses the finding's **identity**:

```
(location, source, name)
```

— which check found it, which file/record it came from, and its label. If an
identity is in the new run but not the baseline, it's **added**; in the
baseline but not the new run, **removed**; in both but with a different
**command, schedule, signature, or set of flags**, it's **changed**.

**One honest caveat.** Shell and cron findings are named by line number
(`~/.zshrc:12`). If you insert a line *above* an existing suspicious one, its
number shifts, and the diff reports the old line as removed and a new one as
added. That's a limitation of line-based identity, not a real change — worth
knowing so you read the diff correctly.

## 3. Lab — see a change, by hand first

You don't need the new feature to understand it: pershunt already has `--json`,
which dumps findings as structured text. You'll snapshot that, make a change,
and `diff` the two — which is exactly the job the new `--diff` will do for you
in plain language.

Scope to launchd with `--only launchd` so there's **no `sudo` and no password
prompt** (a full baseline would include Login Items, which needs root).

### 3.1 Baseline

```bash
cd ~/Projects/pershunt
python3 pershunt.py --only launchd --json > /tmp/before.json
```

### 3.2 Make a change

Plant the Lesson 1 test agent (harmless; it only writes a log line):

```bash
lab/plant_user_agent.sh
```

### 3.3 Snapshot again and compare

```bash
python3 pershunt.py --only launchd --json > /tmp/after.json
```

```bash
diff /tmp/before.json /tmp/after.json
```

The `diff` shows `after.json` gaining the `com.pershunt.lab.hello` block — the
new agent, caught by comparing against the baseline. Reading raw JSON `diff` is
clumsy, which is the whole point: the `--diff` feature you build next turns
this into "Added: com.pershunt.lab.hello …".

### 3.4 Clean up

```bash
lab/cleanup.sh
```

```bash
rm /tmp/before.json /tmp/after.json
```

## 4. Check yourself

1. Why is a *change* at startup a stronger signal than the mere presence of an
   item?
2. What three things make up a finding's identity — i.e. how does pershunt
   decide two findings across runs are "the same thing"?
3. An item is in both runs but its command line is different. Is that added,
   removed, or changed?
4. You add a new line at the *top* of `~/.zshrc`. Why might the diff show an
   existing suspicious line as both removed and added?
5. Why can you baseline `--only launchd` without `sudo`, but a full baseline
   needs it?
