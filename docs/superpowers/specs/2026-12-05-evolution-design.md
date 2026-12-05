# Evolution: rename, archive and supersede without broken links

Status: decided 2026-12-05 under the owner's "keep going until all is done". Calls made without the owner are marked *(call)*. This is design 3 of 3, built on everyday helpers (`items.*`).

## Intent

Work grows and changes shape. The owner wants to rename, regroup, retire and replace things without losing their history, marks or links, so the workspace stays tidy instead of piling up.

## Goals

1. **`storage rename SCOPE NEW`** moves a scope (folder or project, with its children) and carries along:
   - its records;
   - project state (run history, receipts);
   - item marks.

   It refuses a running project, an existing target, and any move that would put a project inside a project or a scope inside a project.
2. **`query rename OLD NEW`** keeps every revision, tag and description.
3. **`items archive KIND NAME [--undo]`** retires anything. Archived items drop out of `items recent` and `items find` unless `--all` is given. Scopes also get status `archived` (`open` again on undo), and profiles are archived in the vault (un-archived on undo).
4. **`items supersede KIND OLD NEW`** records that OLD is replaced by NEW and archives OLD. `items get OLD` shows `superseded_by`, and `items get NEW` shows `supersedes`.
5. **Renames are remembered** (`item_renames`): `items recent` and `used_with` count runs under the old name toward the new one, and `items get` shows `renamed_from`.

## Non-goals

- **Renaming datasets** *(call: versions are immutable and their manifests name the dataset; supersede an old dataset with a new one instead)*.
- **Renaming workspaces** *(call: rarely needed; supersede covers it)*.
- **Merging or splitting items.**

## Anti-goals

- A rename that leaves half the state under the old name, or loses marks or history.
- An archived item that becomes unusable. Archive only hides; everything still works by name.

## Design

**Migration 7:**
- `ALTER TABLE item_marks ADD archived_at TEXT`;
- `ALTER TABLE item_marks ADD superseded_by TEXT`;
- `CREATE TABLE item_renames (kind, old, new, at)`.

**`storage.rename`** (in `storage/handlers.py`, using a new `scope.rename(home, old, new)`):
1. Check both names, that `new` and its folder don't exist, that it isn't the old scope or inside it, and the nesting rules.
2. Refuse when any project being moved is running (`projects.busy`).
3. `os.rename` the folder and then the project state, rolling back on error. A locked file or another drive gives `SCOPE_MOVE_FAILED`, because a copy-then-delete fallback could leave two half copies. Create missing parent records, then rename the records of the scope and its children, then `state/projects/<old>` → `<new>`.
4. Update `item_marks` (kind `scope`, the name and every child), and add one `item_renames` row for the scope. Its children follow by prefix when reading.

The report warns `VENV_MOVED` when a moved project has a `.venv`, because console scripts hold absolute paths; `storage sync` rebuilds it.

**`query.rename`** (in `queries/handlers.py`): in one transaction, update `queries.name` and `query_revisions.name`, replace the FTS row, update `item_marks`, and add an `item_renames` row. Revision files keep their paths, since the stored `path` column is used as is. An existing target → `QUERY_EXISTS`.

**Archive and supersede** go in `items/core.py`: `archive(home, kind, name, undo)` and `supersede(home, kind, old, new)`.
- Both items must exist, they can't be the same, and the kinds must match.
- Native effects are applied where a store has its own archive: scope status, and vault `archived_at` through `ProfileStore.archive` and a new `ProfileStore.unarchive`.
- Undoing an archive also clears `superseded_by`.

**Renames in recents:** a resolver maps a name used by a run to its newest name, following chains. Only renames made after the run apply, so a new item that reuses an old name keeps its own runs. For scopes, a renamed prefix maps its children too. `recent`, `used_with` and `last_use` apply it the same way they apply profile aliases.

## Approaches considered

1. **Rewrite old run params on rename.** *Rejected:* run history is a record of what happened, and rewriting it is the kind of silent change the owner wants to avoid.
2. **Keep a rename map and apply it when reading.** *Chosen:* history stays true, and current names still come out.

## Left to the builder

Exact warning texts, and whether `items list` shows archived marks (it does, with `archived_at`).
