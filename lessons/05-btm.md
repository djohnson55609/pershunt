# Lesson 5 — Login Items and background items (BTM)

The first four lessons each looked at one *place* a program can start from.
This lesson looks at the **list macOS itself keeps** of background items:
the Background Task Management (BTM) database.

## 1. What BTM is

macOS 13 added one central registry of everything allowed to run in the
background — login items, helper tools, and (migrated in) the old-style
agents and daemons. It's what you see in **System Settings → General → Login
Items & Extensions**, under "Allow in the Background".

You read it with:

```bash
sudo sfltool dumpbtm
```

**It needs root** — `sfltool dumpbtm` reads every user's records, so macOS makes
you authenticate (that's the password prompt). Without `sudo` it refuses, and
`pershunt` marks the whole section *skipped* rather than pretending it's empty.
The output is grouped into **per-UID blocks**:

- `Records for UID -2` — the "nobody" / global scope.
- `Records for UID 0` — root.
- `Records for UID <your uid>` (e.g. 501) — you.

| | macOS | Windows | Linux |
|---|-------|---------|-------|
| background list | BTM (`sfltool dumpbtm`) | Startup apps (Task Manager) | `~/.config/autostart/*.desktop` |

## 2. Reading an item

Each item looks like this:

```
 #1:
                 UUID: DA5B75EA-...
                 Name: NordVPN
       Developer Name: Example Corp
      Team Identifier: W5W395V82Y
                 Type: app (0x2)
                Flags: [  ] (0)
          Disposition: [enabled, allowed, visible, notified] (0xb)
           Identifier: com.example.vpn
```

The fields that matter for persistence:

- **Type:**
  - `login item` — opens at login (the classic "Login Items" entry).
  - `app` — an application allowed to run in the background.
  - `developer` — a modern helper registered by an app via `SMAppService`.
  - `legacy daemon` / `legacy agent` — **registered through the old
    ServiceManagement API**. A `legacy daemon` here is one of the
    `/Library/LaunchDaemons` jobs from Lesson 2, now tracked in BTM too.
- **Developer Name / Team Identifier:** who signed it. Empty or `(null)` on a
  non-Apple item means you can't tell who's behind it.
- **Disposition** — four on/off bits:
  - `enabled` / `disabled`
  - `allowed` / `disallowed` (you or an MDM profile blocked it)
  - **`visible` / `hidden`** — whether it shows in the normal list
  - `notified` / `not notified` — whether macOS told you when it appeared

The stealth signal is **hidden** (especially hidden *and* enabled): something
that runs at every login but doesn't show up where you'd look for it.

## 3. Lab — add a hidden login item, find it, remove it

You add Apple's **Calculator** as a **hidden** login item (harmless; removed in
a moment), find it two ways, then delete it. Adding and removing the item is
your own login item, so that part needs no `sudo` — only an Automation
approval. **Reading the BTM dump needs `sudo`**, so the `sfltool` commands
below use it (you'll enter your password).

### 3.1 Confirm it's not there yet

```bash
sudo sfltool dumpbtm | grep -i -A3 calculator
```

Nothing should match.

### 3.2 Add it, hidden

```bash
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/System/Applications/Calculator.app", hidden:true}'
```

The first time you drive System Events this way, macOS shows an **Automation**
prompt: "Terminal wants to control System Events." That's TCC — approve it (or,
if you'd rather not, note it and read along; you can grant it later in System
Settings → Privacy & Security → Automation). Approving it is what lets the
script add the item.

### 3.3 Find it two ways

```bash
sudo sfltool dumpbtm | grep -i -A6 calculator
```

and open **System Settings → General → Login Items & Extensions**.

**A gotcha worth learning:** the `hidden:true` you passed is the old
*LSSharedFileList* "start hidden" attribute (the app opens without a window),
and it is **not** the same as BTM's `visible`/`hidden` disposition bit. So in
the dump this item still reads **`visible`**, not `hidden`. BTM's own `hidden`
state is rarer — set by the app that registers the item — and is the real
stealth signal pershunt flags.

The point of *this* step is different and just as important: **a login item
you added now shows up in the dump.** That is the whole value of scanning BTM —
anything that arranged to run at login, by you or by something else, is listed
here where a scan can catch it. pershunt will surface your Calculator entry
(it won't flag it — it's Apple-signed and visible), the same way it surfaces
every other background item, flagged or not.

### 3.4 Remove it

```bash
osascript -e 'tell application "System Events" to delete login item "Calculator"'
```

Confirm it's gone:

```bash
sudo sfltool dumpbtm | grep -i -A3 calculator
```

(Back to nothing.) You'll run `pershunt --only btm` against this kind of item
at the end of the lesson, once the check is built.

## 4. Check yourself

1. What does `sfltool dumpbtm` show, and what System Settings screen is it
   behind?
2. An item's BTM disposition says `hidden`. Why does that matter for
   persistence — and why is that *not* the same as an app's old "start hidden"
   login-item attribute?
3. You see a `legacy daemon` in the dump. What from Lesson 2 does it
   correspond to?
4. What are the three UID blocks in the output, and whose items are in each?
5. What's the Windows equivalent of this list, and the Linux one?
