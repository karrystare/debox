"""Copy the shared blocks into every toolkit script.

    uv run python toolkit/template/sync_common.py           # rewrite the scripts
    uv run python toolkit/template/sync_common.py --check   # exit 1 if any script differs

Tools (toolkit/tools) keep the block between the ``# --- kit common: begin`` and
``# --- kit common: end`` lines, a copy of ``kit_common.py``. Utilities (toolkit/utils) keep
the block between ``# --- kit util: begin`` and ``# --- kit util: end``, a copy of
``kit_util.py``. Both sit right after ``from __future__ import annotations``.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path

TEMPLATE = Path(__file__).resolve().with_name("kit_common.py")
UTIL_TEMPLATE = Path(__file__).resolve().with_name("kit_util.py")
TOOLKIT_DIR = Path(__file__).resolve().parents[1]
TOOLS_DIR = TOOLKIT_DIR / "tools"
UTILS_DIR = TOOLKIT_DIR / "utils"
BEGIN = "# --- kit common: begin"
END = "# --- kit common: end ---"
UTIL_BEGIN = "# --- kit util: begin"
UTIL_END = "# --- kit util: end ---"


def block(text: str, begin: str = BEGIN, end_marker: str = END) -> str:
    start = text.find(begin)
    end = text.find(end_marker)
    if start < 0 or end < start:
        raise ValueError(f"no {begin[6:-6]} markers")
    return text[start : end + len(end_marker)]


def scripts(tools_dir: Path = TOOLS_DIR) -> list[Path]:
    found = []
    for folder in sorted(p for p in tools_dir.iterdir() if p.is_dir()):
        pyproject = folder / "pyproject.toml"
        if not pyproject.is_file():
            continue
        meta = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        found.append(folder / meta["tool"]["kit"]["script"])
    return found


def _sync_folder(folder: Path, template: Path, begin: str, end: str, *, check: bool) -> list[Path]:
    if not folder.is_dir():
        return []
    canonical = block(template.read_text(encoding="utf-8"), begin, end)
    stale = []
    for script in scripts(folder):
        text = script.read_text(encoding="utf-8")
        current = block(text, begin, end)
        if current != canonical:
            stale.append(script)
            if not check:
                script.write_text(text.replace(current, canonical), encoding="utf-8")
    return stale


def sync(*, check: bool, tools_dir: Path = TOOLS_DIR, utils_dir: Path = UTILS_DIR) -> list[Path]:
    """Return the scripts whose block differs (and rewrite them unless ``check``)."""
    return [
        *_sync_folder(tools_dir, TEMPLATE, BEGIN, END, check=check),
        *_sync_folder(utils_dir, UTIL_TEMPLATE, UTIL_BEGIN, UTIL_END, check=check),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only report differences")
    args = parser.parse_args()
    stale = sync(check=args.check)
    verb = "differs" if args.check else "updated"
    for script in stale:
        print(f"{script.relative_to(TOOLKIT_DIR)}: {verb}")
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
