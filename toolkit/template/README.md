# toolkit/template: shared code and generators for the tools

Nothing here ships on its own. These files keep the tools under `../tools/` consistent.

| File | What it is | Run it |
|---|---|---|
| `kit_common.py` | The shared block that every tool script carries between `# --- kit common: begin` and `# --- kit common: end ---`: settings reader, `.env` loader, secret scrubbing, network and TLS pre-check, report, JSON output, flags and exit codes. | not directly |
| `sync_common.py` | Copies `kit_common.py` into every tool script. | `uv run python template/sync_common.py` (`--check` only reports) |
| `gen_readmes.py` | Writes `tools/<tool>/README.md` from the tool's docstring, `.env`, `RULES`, `[tool.kit]` and the table in `../README.md`. Keeps the hand-written notes between the notes markers. | `uv run python template/gen_readmes.py` (`--check` only reports) |
| `readme_notes.py` | The first notes for each tool, used only when a README has no notes section yet. | not directly |

## Changing the shared block

1. Edit `kit_common.py`, never the copy inside a script. A test fails when a copy differs.
2. Run `sync_common.py`, then the toolkit tests (`uv run pytest -m "not integration"`).
   `tests/test_kit_common.py` tests the template itself; the tool tests cover each copy.
3. If you changed a flag, exit code or common error, run `gen_readmes.py` too: every README
   lists them.
4. Keep it standard library only, Python 3.12, and working on Linux and Windows: it runs on
   machines with nothing but the bundle.

## Changing a README

- Text above the notes markers is generated: change `gen_readmes.py` (or the tool's `.env`,
  `RULES`, docstring or `[tool.kit]`) and regenerate.
- Text between the markers is yours: edit it in the README directly. CI runs
  `gen_readmes.py --check`, which fails when the generated part is stale.
