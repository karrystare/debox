# Utility box, batch 15: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 7 (monitoring and alerts): `notify`, `retry`, `jobnotify`, `heartbeat`,
`uptimewatch` and `filewatch`.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. `notify`, `jobnotify`, `uptimewatch` and `filewatch` share a copied "notify block".
It handles channel settings under each utility's own prefix, Slack, Teams, Telegram, SMTP
and webhook senders, and per-channel failure reasons without URLs. `heartbeat`,
`uptimewatch` and `filewatch` are server-shaped: they loop on an interval, emit one event per
check, stop at `--duration` or Ctrl-C, and have `--once` for cron.

**Tech Stack:** Python 3.12, standard library only (urllib, smtplib, sqlite3, subprocess).

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Webhook URLs, bot tokens, ping URLs and SMTP passwords are secrets. They are registered as
  soon as the channels are picked, so they are masked everywhere, including the output tail
  that jobnotify echoes and sends.
- No dependencies, so each utility is a single file that runs anywhere Python 3.12 does.

## Design decisions (A/B)

- **Sending.** A: each channel's plain HTTP API over urllib, plus smtplib. B: Apprise, which
  covers 100+ services. A keeps the utilities dependency-free and covers the five channels
  people asked for. **A chosen**; the generic webhook reaches anything else.
- **Teams.** A: an Adaptive Card body, which Teams workflows ("When a Teams webhook request
  is received") need and the retiring connector webhooks accept. B: the old MessageCard.
  **A chosen.**
- **One failing channel.** A: warn and carry on; fail only when no channel took the message.
  B: fail on the first. A means a broken Slack hook does not hide the email. **A chosen.**
- **Alert noise (uptimewatch, filewatch).** A: alert on a change of state (down, back up,
  late, arrived, stale, moving again). B: alert on every failed check. **A chosen**, with
  `--fails N` in a row before uptimewatch calls a target down.
- **retry jitter.** A: full jitter between half and all of each wait. B: none. A spreads out
  jobs that fail together. **A chosen**, and `--no-jitter` gives B.

## Tasks

- [x] notify: channel picking, the five senders, failure reasons, `--check`, `--stdin`.
  Tests use fake HTTP and a fake SMTP.
- [x] retry: doubling and capped waits, jitter, `--retry-on`, `--timeout`, `--deadline`, and
  settings defaults.
- [x] jobnotify: streaming output with a kept tail, timeout kill, `--on`, scrubbing, and
  warn-only notify failures.
- [x] heartbeat: atomic file, URL ping (GET, HEAD, POST), SQLite upsert, a loop with
  `--duration`, and BEATS_FAILED only when every target failed.
- [x] uptimewatch: target syntax (`=CODE`, `~TEXT`, `host:port`), parallel checks,
  fails-in-a-row, recovery message, `--once`. Tests run against a local HTTP server.
- [x] filewatch: late-by-deadline with a daily reset and settle time, stale and moving
  again, folder or glob, `--recursive`, `--once`.
- [x] Live checks in the apps job, against httpbin, greenmail and real commands, plus README
  notes and the generated READMEs.
