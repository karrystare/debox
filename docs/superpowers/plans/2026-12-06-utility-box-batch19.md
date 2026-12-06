# Utility box, batch 19: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 10 (API and web), part 1: `webhookcatch`, `mockapi`, `httpbench` and
`harreplay`.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. Both servers use the standard library's `ThreadingHTTPServer` on a background
thread; the main thread waits in `serve()` for Ctrl-C, `--duration` or a stop event.

**Tech Stack:** Python 3.12, standard library only.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Servers listen on 127.0.0.1 by default; other machines need `--host 0.0.0.0`.
- Secret headers (`Authorization`, `Cookie`, API keys, signatures) and token-like query
  values are hidden on screen, in JSON and in saved files.

## Design decisions (A/B)

- **HTTP server.** A: `http.server.ThreadingHTTPServer`. B: a framework such as aiohttp or
  Flask. A needs no dependency and covers a catcher and a fixture server. **A chosen.**
- **Fixture layout (mockapi).** A: files mirror paths, with `_name` wildcards and
  `name.METHOD.json` for other methods, plus an optional `"$mock"` envelope. B: one routes
  file (YAML) that maps paths to bodies. A lets people drop in captured responses with no
  extra file. **A chosen.**
- **Load generation (httpbench).** A: a thread pool over urllib, with a fixed request count.
  B: asyncio with aiohttp. A is enough for a "small load test" and needs no dependency.
  **A chosen**, capped at 100,000 requests and 200 workers.
- **Replay (harreplay).** A: send the recorded headers minus hop-by-hop and pseudo headers,
  and compare the status with the recording. B: rebuild the request from scratch. A
  reproduces what the browser did. **A chosen.**

## Tasks

- [x] webhookcatch: catch, print and save with secrets hidden; `--count`, `--duration`;
  port in use; bad status; binary bodies.
- [x] mockapi: exact, wildcard, per-method and index routes; `$mock` status and headers;
  404 with routes; path traversal refused; broken fixture; error rate and CORS; bad input.
- [x] httpbench: percentiles and statuses with a token kept secret; errors fail unless
  allowed; p95 limit; POST body from a file; connection errors; bad input; nearest-rank
  percentiles.
- [x] harreplay: list; replay against another base with the recorded body and headers;
  `--no-cookies` and `-H`; status change fails; bad choices; not a HAR; network error.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
