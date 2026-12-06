# Utility box, batch 17: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 9 (system and host), part 1: `portwho`, `diskhog`, `envaudit` and `whichall`.
`sysinfo` and `snapshot` shipped earlier; part 2 (javacheck, pythoncheck, limits, procwatch)
is batch 18.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. No shared block beyond `kit util`.

**Tech Stack:** Python 3.12; `psutil>=6,<8` for portwho (already in the utils group); the
rest use the standard library only.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Read-only on the host, except diskhog's `--save`, which writes only the file named.
- Linux and Windows both work: PATH uses `os.pathsep`, Windows commands are found by
  `PATHEXT`, folders compare with `normcase` and `realpath`.

## Design decisions (A/B)

- **Port to process (portwho).** A: `psutil.net_connections`, one API on every OS. B: parse
  `ss`, `netstat` or `lsof` output. A is one code path and testable with a real socket.
  **A chosen.** Without admin rights, hidden PIDs are reported as a warning, not an error;
  a refused listing (macOS) exits 3.
- **Growth (diskhog).** A: an explicit snapshot file (`--save`, `--compare`). B: a state file
  in a cache folder the tool picks. A writes nothing unless asked and keeps runs
  reproducible. **A chosen.**
- **Secret detection (envaudit).** A: hide by variable name plus URL passwords, with
  `ENVAUDIT_HIDE` for extra names. B: entropy guessing. A is predictable and explainable.
  **A chosen.**
- **Linked PATH folders.** `/bin` linked to `/usr/bin` would show every command as shadowed.
  Folders are keyed by real path, so a link to a folder already listed counts as a
  duplicate (envaudit) and is searched once (whichall).

## Tasks

- [x] portwho: a port held by this process, `--listening`, a free port, bad input, refused
  listing, command-line secrets found.
- [x] diskhog: largest folders and files, skip and top, save then compare, paths from `.env`,
  bad path, bad snapshot.
- [x] envaudit: secrets hidden in JSON and human output, missing, duplicate and shadowed PATH
  folders, linked folders, `--grep` and a bad pattern.
- [x] whichall: every copy in PATH order with the winner and version, `--no-version`, a
  missing command exits 1, no command, linked folders searched once.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
