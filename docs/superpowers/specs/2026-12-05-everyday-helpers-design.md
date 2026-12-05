# Everyday helpers: recents, pins, categories, notes and one search

Status: decided 2026-12-05 under the owner's "keep going until all is done". Calls made without the owner are marked *(call)*. This is design 2 of 3; it follows project storage and precedes evolution.

## Intent

Recording everything isn't enough. Past a certain size, a pile of records means nothing. The owner wants debox to surface the right few things:
- what they used recently;
- what they marked as important;
- what category something belongs to;
- a note on why it exists.

They want this through simple get/set calls, from the CLI and later from a notebook and a UI. The aim is never to redo old work because it couldn't be found.

## Goals

1. **`items recent`:** the most recently used profiles, saved queries, storage scopes (projects included), datasets and workspaces, with when each was last used and how often. It can be filtered by kind, and by a scope: "what did I use with project P?".
2. **`items find TEXT`:** one search across every registry (profiles, queries, scopes, datasets, workspaces) plus notes and categories.
3. **`items get KIND NAME`:** one view of anything. It shows:
   - its own record (purpose, description, tags, classification);
   - the debox marks (pinned, category, note);
   - last used and the number of uses;
   - the items it was used with.
4. **`items set KIND NAME [--category C] [--note N] [--pin | --unpin]`:** the setter. `items list [--pinned] [--category C] [--kind K]` is the browser.

## Non-goals

A web UI, Python facades and notebook display (design 4); rename, archive and supersede (design 3); automatic categorisation.

## Anti-goals

- A second activity log that can disagree with run history.
- Recents that show a secret or bind value.
- Marks lost when the owner rebuilds an index (`dataset rebuild`).

## Design

**Recents come from run history** *(call)*. Every operation already goes through the Dispatcher and is stored in `runs` with sanitized params. A fixed map from param keys to item kinds turns each run into item references:
- `profile` and `secrets` → profile;
- `scope` → scope;
- `dataset` and `left`/`right` → dataset;
- `workspace` → workspace;
- `name` in `query.*` and `api.fetch` → query; `name` in `vault.*` → profile.

`items.*` and `runs.*` operations are ignored. The newest run per item wins, and uses are counted. Values that look like hashes (`sha256:`) are skipped. A dataset reference `name@3` counts toward `name`. Profile aliases resolve to the current name through the vault. With `--scope P`, only runs that referenced P count, and P itself is left out.

**Marks** live in registry migration 6: `item_marks(kind, name, pinned, category, note, updated_at, PRIMARY KEY(kind, name))`. That's the registry's primary state; marks are never part of a rebuild. Categories are free text, lowercased and trimmed; `items list` reports the categories in use. Setting a mark on an item that doesn't exist fails with `ITEM_NOT_FOUND`. Profile marks live in the registry too, keyed by profile name *(call: it keeps the vault schema untouched; rename handling comes in design 3)*.

**Search** asks each store with its existing search, so there's no new index:
- the vault: `ProfileStore.find(text=)`;
- queries: the `queries_fts` match;
- datasets: `DatasetIndex.find(text=)`;
- scopes: name and purpose substring;
- workspaces: name and purpose;
- marks: note and category substring.

Each hit is `{kind, name, summary, pinned, category}`, with pinned items first, then grouped by kind.

**Kinds:** `profile`, `query`, `scope`, `dataset`, `workspace`. A scope shows its own kind (`folder` or `project`) in its summary.

**Area:** `src/debox/items/` with `core.py` (reference extraction, marks, search), `handlers.py` (`items.recent`, `items.find`, `items.get`, `items.set`, `items.list`) and `cli.py` (`debox items …`). All of it is local and read-mostly (S0).

## Approaches considered

1. **A new access log** written by every handler. *Rejected:* it duplicates run history, and every handler would have to remember to write it.
2. **Derive recents from run history.** *Chosen:* no new writes, and it works for past runs too.
3. **Put marks in each store** (a column in queries, profiles, scope records…). *Rejected:* five schema changes and five setters, against one table.

## Left to the builder

The exact summary text per kind, and the limits (recent default 20, max 200; find max 200).
