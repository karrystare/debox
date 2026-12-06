# Utility box, batch 21: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 10 (API and web), part 3: `curlconvert`, `llmping` and `linkcheck`. This
completes group 10.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. llmping and linkcheck are tested against local HTTP servers.

**Tech Stack:** Python 3.12, standard library only.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- curlconvert moves secrets (Authorization, Cookie, API key headers, `-u` passwords) into
  `os.environ[...]` lookups unless `--keep-secrets` is given.
- llmping's key is never printed. Its tiny call asks for at most 16 tokens, and
  `--no-call` spends nothing.
- linkcheck stays on the start host, honours robots.txt and is capped by
  `LINKCHECK_MAX_PAGES`.

## Design decisions (A/B)

- **curl parsing.** A: `shlex` plus an explicit table of supported options, failing loudly
  on others. B: a best-effort parser that drops unknown options. A never produces silently
  wrong code. **A chosen.** The reverse direction reads literal values with `ast`, never
  `eval`.
- **LLM APIs.** A: raw HTTP to each provider's documented endpoints (models list, one
  chat or messages call). B: each vendor's SDK. A is one small script for three APIs and
  OpenAI-compatible servers, and a check that needs no SDK installs. **A chosen.** The
  Anthropic version header is a setting, so it can move forward.
- **Crawling.** A: breadth-first by depth with a thread pool, using GET for pages and HEAD
  (falling back to GET) for leaf and external links. B: a crawler library. A is small and
  predictable, and needs no dependency. **A chosen.**

## Tasks

- [x] curlconvert:
  - A browser copy becomes Python, with secrets moved to the environment.
  - `--keep-secrets` with `-k`, `-L`, `-u`, `-X` and joined `-d`.
  - `-G` and Windows `^` line continuations.
  - Form uploads.
  - requests back to curl, round-tripped.
  - Bad input and unsupported options.
- [x] llmping:
  - OpenAI-compatible: models are listed, then the first one is called.
  - Anthropic headers and the messages call.
  - Azure deployment URLs.
  - Wrong-key and rate-limit reasons.
  - `--no-call`.
  - Bad input and network errors.
- [x] linkcheck:
  - Broken links are listed with the pages they are on.
  - Slow pages.
  - robots.txt is honoured.
  - Depth: the deepest links are checked but not crawled.
  - External links are checked only with `--external`.
  - The max-pages cap.
  - Falls back to GET when HEAD is refused.
  - The start page fails.
  - Bad input.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
