# Items in the notebook: `debox.Items` and rich display

Status: decided 2026-12-05 under the owner's "keep going until all is done". Calls made without the owner are marked *(call)*. This is design 4: it brings everyday helpers and evolution into notebooks.

## Intent

The owner wants to look things up "in the notebook or in the app/web UI" so they don't repeat old work. The helpers exist on the CLI (`debox items …`). This design brings them into Jupyter, where the owner already works.

## Goals

1. **`debox.Items(settings=None)`**, also available as `Workspace.items` (sharing its session), with `recent`, `find`, `get`, `set`, `list`, `archive` and `supersede`. Each one dispatches the matching `items.*` operation; a failure raises `OperationError`.
2. **Results render as tables in Jupyter** through `_repr_html_`:
   - list results show kind, name, a pin mark, category, summary or note, last used and uses;
   - `get` renders as a small card, with renamed-from, supersedes and used-with.
   - Outside Jupyter they stay plain `list` and `dict` values, so scripts are unaffected.

## Non-goals

- **A web UI** *(call: a local server is a new security surface (port, auth, CSRF). It deserves its own design with the owner, after the notebook surface has been used.)*
- **The layer 3 notebook plan** (`docs/plans/2026-12-05-notebook-layer3-enhancement-plan.md`). It has open questions only the owner can answer.

## Anti-goals

- Display that runs code from the data: every value is escaped with `html.escape`.
- A second code path around the Dispatcher.

## Design

- `src/debox/items/facade.py`:
  - `Items` holds a dispatcher, its own session or the workspace's;
  - `ItemList(list)` and `Item(dict)` carry `_repr_html_`;
  - `debox.Items` is exported.
- `Workspace.items` is a property returning `Items(dispatcher=self._dispatcher)`.

## Approaches considered

1. **Methods directly on `Workspace`.** *Rejected:* items are home-wide, not per workspace, and a notebook without a workspace should still be able to use them.
2. **A standalone `Items` class, also reachable from `Workspace`.** *Chosen.*
