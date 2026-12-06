# Utility box, batch 23: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 11 (everyday developer helpers), part 2: `epoch`, `freeport`, `render`,
`gitstats`, `fileshare`, plus `textclean`, which Tuấn asked for in the thread. This completes
group 11 (`uuidulid` shipped in batch 1).

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. fileshare is a server; the rest are one-shot.

**Tech Stack:** Python 3.12, standard library, plus `jinja2>=3.1,<4` (render, added to the
`utils` dependency group) and `tzdata` (epoch, for time zones on Windows). gitstats needs `git`
on PATH.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- render runs templates in Jinja's sandbox with `StrictUndefined`, and output files stay
  inside the output folder.
- fileshare always asks for a password, is read-only unless `--upload`, hides dotfiles and
  refuses paths and links that leave the folder. A fixed `FILESHARE_PASSWORD` is never
  printed; a fresh one is shown once at start, because the person has to pass it on.
- textclean never changes text with `--reveal`, and reports what it removed.

## Design decisions (A/B)

- **Free port test.** A: try to bind the port (with `SO_EXCLUSIVEADDRUSE` on Windows). B: try
  to connect to it. A also catches ports reserved by Windows and ports bound without a
  listener, which is what a server started next would hit. **A chosen.**
- **Templates.** A: Jinja's `SandboxedEnvironment` with `StrictUndefined`. B: `string.Template`.
  A has loops and filters people expect from Ansible and dbt; the sandbox keeps it safe.
  **A chosen.**
- **Git data.** A: one `git log --numstat` call, parsed. B: a git library (GitPython,
  dulwich). A needs no dependency and honours `.mailmap`. **A chosen.**
- **File share auth.** A: HTTP Basic with a random password per run and a lockout after 10
  wrong tries. B: a secret token in the URL. A keeps the secret out of browser history and
  server logs. **A chosen.**
- **Text cleaning.** A: one pipeline of switchable steps, defaults set for pasted text. B:
  separate tools per step. A is what someone cleaning a paste wants in one command.
  **A chosen.**

## Tasks

- [x] epoch: units guessed from size; zone and ISO round trip; ISO without an offset is read
  in the zone; `--unit` and `now`; bad input and zones.
- [x] freeport: picks a free port; `--check` reports taken ports; `--range` with `--count`;
  UDP; bad ranges and a foreign bind address.
- [x] render: `.env` values and `--set`; one file per CSV row; a missing value fails and
  writes nothing; names cannot leave the output folder; the sandbox refuses internals;
  `--force`; duplicate names; syntax errors name the line.
- [x] gitstats: authors, files and folders; date range and path; no commits; not a
  repository; binary files; git missing.
- [x] fileshare: password, listing and download; hidden and outside paths refused (encoded
  `..` and backslashes too); links outside refused; uploads only with `--upload`, never
  overwriting, names stripped of folders; the size limit; a fresh password works; lockout.
- [x] textclean: the default clean and its counts; helpers together; trim and empty-line
  settings; keep switches; emoji joiner kept; NFKC; cases; slug, sort and unique; reveal;
  output file; other encodings; bad setting.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
