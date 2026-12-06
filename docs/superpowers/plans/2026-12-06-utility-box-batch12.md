# Utility box, batch 12: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The rest of the pipelines group: `queuedepth`, `airflowstatus`, `sparklog`,
`cronexplain` and `backfillplan`.

**Architecture:** Four-file folders on the `kit util` block, tests in each folder's `tests/`.
`queuedepth` and `airflowstatus` call HTTP APIs with `urllib` (SQS through `boto3`);
`sparklog`, `cronexplain` and `backfillplan` work offline on a file or on their arguments.

**Tech Stack:** Python 3.12; `boto3>=1.35,<2` (queuedepth), `tzdata>=2024.1` (cronexplain,
for Windows, which has no system time zone database).

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- All five are read-only. `backfillplan` prints commands; it never runs them.
- Broker, Airflow and AWS logins never appear in output.

## Design decisions (A/B)

- **ActiveMQ depth.** A: Jolokia over HTTP (the web console's `/api/jolokia` for Classic,
  `/console/jolokia` for Artemis). B: STOMP or OpenWire statistics plugins, which must be
  enabled on the broker. Jolokia is on by default in both, so **A chosen**.
- **SQS.** A: `boto3`, which brings the whole AWS credential chain (profiles, SSO, roles).
  B: hand-written SigV4 over `urllib`, which only takes static keys. **A chosen**.
- **Airflow 2 and 3.** Airflow 3 serves `/api/v2` with bearer tokens from `/auth/token`;
  Airflow 2 serves `/api/v1` with basic auth. The tool asks `/api/v2/version` first and falls
  back to v1, or follows `AIRFLOW_API`.
- **Cron times.** Walk wall-clock minutes in the chosen time zone with `zoneinfo` rather than
  add `croniter`: day-of-month and day-of-week combine with OR when both are restricted, as
  Vixie cron does; times skipped by a DST jump are left out and said so.
- **Backfill end date.** A date-only end is inclusive (`2024-01-01 2024-01-31` is January);
  an end with a time is exclusive. Windows align to calendar boundaries and are clipped to
  the range.

## Review Focus

1. A RabbitMQ queue with messages and no consumers: named, and exit 1 with
   `--require-consumers`. Test in Task 1.
2. Airflow 2 server (v2 answers 404): falls back to v1 and basic auth. Test in Task 2.
3. A Spark event log cut off mid-line (application still running): summarised with a
   warning. Test in Task 3.
4. `0 0 31 2 *` (never runs): said so instead of looping forever. Test in Task 4.
5. A range that would make more windows than `--max-windows`: refused. Test in Task 5.

---

### Task 1: queuedepth (check)

- [x] Tests: RabbitMQ (fake HTTP), ActiveMQ Classic and Artemis Jolokia answers, SQS (fake
  boto3); pattern filter; `--warn` and `--require-consumers` give exit 1; 401 exit 3.
- [x] Implement; live step against the RabbitMQ and Artemis containers.

### Task 2: airflowstatus (check)

- [x] Tests (fake HTTP): v2 with a token, v1 fallback, health, import errors, failed runs
  with their failed tasks, `--since`, DAG pattern; exit 1 on failures; 401 exit 3.
- [x] Implement.

### Task 3: sparklog (oneshot)

- [x] Tests: synthetic event log: app summary, slowest stages, skewed stages, spill and
  shuffle totals, failed tasks and lost executors; `.gz` and rolling-log folders; a cut-off
  last line; not an event log exits 2.
- [x] Implement; live step: an event log written by `spark-submit` of the Pi example.

### Task 4: cronexplain (oneshot)

- [x] Tests: words for common strings, names and steps, `@daily`, next runs in a time zone,
  DOM/DOW OR rule, DST gap, never-matching strings, bad fields exit 2.
- [x] Implement.

### Task 5: backfillplan (oneshot)

- [x] Tests: day, week, month and hour windows with clipping, `--every`, inclusive and
  exclusive ends, `--template` with `--shell bash|powershell|cmd`, `--reverse`, JSON and
  CSV, `--max-windows`.
- [x] Implement.

### Task 6: docs and checks

- [x] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
