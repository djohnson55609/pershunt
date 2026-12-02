# pershunt — macOS Persistence Hunter

`pershunt` finds everything set to start automatically on a Mac — the places
attackers use to survive a reboot — and explains each one, with its Windows
and Linux equivalent. It only reads; it never changes anything. It is built
one lesson at a time alongside hands-on labs in [`lessons/`](lessons/).

**Status:** Lesson 1 (User LaunchAgents) in progress.

## Usage

```bash
python3 pershunt.py
```

## Tests

```bash
python3 -m unittest -v
```

Standard library only; runs on Apple's system Python 3.9.

## Later ideas

Locations outside the current lesson plan:

- Kernel and system extensions
- Configuration profiles
- Authorization plugins
- Browser extensions
- TCC privacy permissions
