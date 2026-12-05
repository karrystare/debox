"""Copy the kit common block into every toolkit script.

    uv run python toolkit/template/sync_common.py           # rewrite the scripts
    uv run python toolkit/template/sync_common.py --check   # exit 1 if any script differs

Each script keeps the block between the ``# --- kit common: begin`` and ``# --- kit common: end``
lines, right after ``from __future__ import annotations``.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path

TEMPLATE = Path(__file__).resolve().with_name("kit_common.py")
TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
BEGIN = "# --- kit common: begin"
END = "# --- kit common: end ---"


def block(text: str) -> str:
    start = text.find(BEGIN)
    end = text.find(END)
    if start < 0 or end < start:
        raise ValueError("no kit common markers")
    return text[start : end + len(END)]


def scripts(tools_dir: Path = TOOLS_DIR) -> list[Path]:
    found = []
    for folder in sorted(p for p in tools_dir.iterdir() if p.is_dir()):
        pyproject = folder / "pyproject.toml"
        if not pyproject.is_file():
            continue
        meta = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        found.append(folder / meta["tool"]["kit"]["script"])
    return found


def sync(*, check: bool, tools_dir: Path = TOOLS_DIR) -> list[Path]:
    """Return the scripts whose block differs (and rewrite them unless ``check``)."""
    canonical = block(TEMPLATE.read_text(encoding="utf-8"))
    stale = []
    for script in scripts(tools_dir):
        text = script.read_text(encoding="utf-8")
        current = block(text)
        if current != canonical:
            stale.append(script)
            if not check:
                script.write_text(text.replace(current, canonical), encoding="utf-8")
    return stale


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only report differences")
    args = parser.parse_args()
    stale = sync(check=args.check)
    verb = "differs" if args.check else "updated"
    for script in stale:
        print(f"{script.relative_to(TOOLS_DIR)}: {verb}")
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
