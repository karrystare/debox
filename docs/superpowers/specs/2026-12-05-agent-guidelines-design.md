# Agent coding guidelines: design

Date: 2026-12-05 · Status: in review (PR) · Size: small change

## Intent

Tuấn wants one concise rule file that every AI coding agent working on debox reads first and
follows: coding standards, tests, docs, anti-patterns, a review-and-fix loop and an A/B habit
for choosing between approaches. Future work in this project follows it.

## Goals

- `AGENTS.md` at the repository root: short, imperative, grounded in what the code already does.
- Keeps every rule now in `CLAUDE.md` (handler dispatch, lifecycle, adapters, layout, Git holds
  fresh source only, contracts, checks), so nothing is lost.
- `CLAUDE.md` becomes a pointer that imports `AGENTS.md`, so Claude Code and other agents
  (Codex, Cursor, Copilot) read the same text.

## Non-goals

- No code, CI or tooling change. No lint rule that enforces the guidelines.
- No change to `toolkit/` or its READMEs (PR 60 is building utilities there).

## Anti-goals

- A long essay agents skim past. Target: under about 200 lines, one rule per bullet.
- Rules that contradict the code or the existing READMEs.

## Approaches

1. **AGENTS.md as the one source, CLAUDE.md imports it (chosen, my recommendation; Tuấn can
   switch).** One text for every agent, no drift.
2. Keep CLAUDE.md for architecture, add AGENTS.md for process. Two files drift.
3. Short AGENTS.md index plus `docs/guidelines/*.md`. Agents often skip linked files.

## Content outline

1. Read first: design docs, plans, READMEs per area.
2. Architecture rules (verbatim from the old CLAUDE.md, plus the modules/DI layer for every
   service and the toolkit tools/utilities contract).
3. Coding standards (Python 3.12, ruff, types, small functions, errors, secrets, paths).
4. Tests (TDD red → green, unit vs integration markers, fakes by injection, no network).
5. Docs (README per area, generated READMEs, specs and plans under `docs/superpowers/`).
6. Workflow: brainstorm → spec → plan → TDD → verify → review-fix loop → PR.
7. A/B: for a non-trivial choice, sketch two options, compare on named criteria, record the
   pick in the spec or PR.
8. Anti-patterns list.
9. Git and PR rules (SHA-256 repo, small PRs, checks before pushing).
10. Definition of done.

## Left to the builder

Wording and ordering inside each section.
