# Agent Coding Guidelines Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a concise `AGENTS.md` at the repository root that every AI agent follows, and make `CLAUDE.md` import it.

**Architecture:** One source file (`AGENTS.md`); `CLAUDE.md` holds only `@AGENTS.md` plus a one-line note. Docs only.

**Tech Stack:** Markdown.

**Spec:** `docs/superpowers/specs/2026-12-05-agent-guidelines-design.md`

## Global Constraints

- Every rule in the old `CLAUDE.md` survives, same meaning.
- `AGENTS.md` stays under about 200 lines; one rule per bullet, imperative mood.
- No file under `toolkit/`, `src/`, `tests/` or `.github/` changes (PR 60 is active in `toolkit/`).
- Rules match the code: `debox.runtime.Handler`, `Dispatcher`, `build_dispatcher(adapters=...)`,
  `src/debox/modules/<module>/types/<platform>/`, toolkit four-file contract, `toolkit/utils/`
  per the utility box design.

## Review Focus

- An agent reading only `CLAUDE.md` must still get every rule: check `@AGENTS.md` import is the first content line.
- A rule that names a path or command that does not exist: grep each path and run each command listed under Checks.
- Contradiction with `toolkit/tools/README.md` (exit codes, flags, `.env` rules): cross-read.
- The architecture rule must state the CLI is not an exception and only unit tests may call internals.
- Length creep past ~200 lines.

---

### Task 1: Write AGENTS.md and point CLAUDE.md at it

**Files:**
- Create: `AGENTS.md`
- Modify: `CLAUDE.md` (replace body)

- [ ] **Step 1:** Write `AGENTS.md` with sections: Read first · Architecture rules · Modules and DI · Toolkit and utilities · Coding standards · Tests · Docs · Workflow (brainstorm → spec → plan → TDD → verify → review-fix → PR) · Choosing between approaches (A/B) · Anti-patterns · Git and PRs · Definition of done · Checks.
- [ ] **Step 2:** Replace `CLAUDE.md` with `@AGENTS.md` and a note that `AGENTS.md` is the single source.
- [ ] **Step 3: Verify.** Every path in `AGENTS.md` exists (except `toolkit/utils/`, planned in PR 60): script in Task 1 notes. `wc -l AGENTS.md` ≤ ~200. `uv run ruff check . && uv run ruff format --check .` still passes (no code touched).
- [ ] **Step 4: Review-fix.** Diff old CLAUDE.md rules against AGENTS.md; fix any dropped rule.
- [ ] **Step 5: Commit** `docs: add AGENTS.md coding guidelines for AI agents`.
