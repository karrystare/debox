"""Which toolkit items a change touches, so CI tests and bundles only those.

    uv run python template/changed_items.py --base <sha> --head <sha> [--github-output FILE]
    uv run python template/changed_items.py --everything [--github-output FILE]

An item is a folder under tools/ or utils/. A change inside an item selects that item. A
change to code every item shares (the kit package, the test harness, the toolkit's
pyproject.toml or uv.lock, this script, the kit workflow) selects everything, and the kit's
own tests too. kit_common.py selects every tool and kit_util.py every utility, because
their blocks are copied into each script. Changes outside the toolkit select nothing.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

TOOLKIT_DIR = Path(__file__).resolve().parents[1]
KINDS = ("tools", "utils")
# Paths (relative to the repository) whose change means every item must be tested again.
SHARED = (
    "toolkit/src/",
    "toolkit/tests/",
    "toolkit/conftest.py",
    "toolkit/pyproject.toml",
    "toolkit/uv.lock",
    "toolkit/template/changed_items.py",
    ".github/workflows/toolkit.yml",
)
BLOCKS = {"toolkit/template/kit_common.py": "tools", "toolkit/template/kit_util.py": "utils"}


@dataclass
class Selection:
    everything: bool = False
    framework: bool = False
    items: list[str] = field(default_factory=list)
    kit: bool = False  # anything under toolkit/ changed (docs and README notes included)

    def runs(self) -> bool:
        return self.everything or self.framework or bool(self.items) or self.kit

    def names(self) -> list[str]:
        return [item.split("/", 1)[1] for item in self.items]

    def test_paths(self) -> list[str]:
        if self.everything:
            return ["tests", *KINDS]
        return (["tests"] if self.framework else []) + [f"{item}/tests" for item in self.items]

    def github_output(self) -> list[str]:
        flag = lambda value: "true" if value else "false"  # noqa: E731
        return [
            f"run={flag(self.runs())}",
            f"everything={flag(self.everything)}",
            f"framework={flag(self.framework)}",
            f"items={' '.join(self.items)}",
            f"names={' '.join(self.names())}",
            f"tests={' '.join(self.test_paths())}",
        ]


def existing_items(toolkit: Path = TOOLKIT_DIR) -> set[str]:
    return {f"{kind}/{path.name}" for kind in KINDS for path in (toolkit / kind).iterdir()
            if (path / "pyproject.toml").is_file()}  # fmt: skip


def select(paths: list[str], existing: set[str]) -> Selection:
    selection = Selection()
    chosen: set[str] = set()
    for path in paths:
        path = path.replace("\\", "/")
        if path.startswith(SHARED):
            selection.everything = selection.framework = True
        if path in BLOCKS:
            chosen |= {item for item in existing if item.startswith(BLOCKS[path] + "/")}
        if path.startswith("toolkit/"):
            selection.kit = True
            parts = path.split("/")
            if len(parts) > 3 and parts[1] in KINDS and f"{parts[1]}/{parts[2]}" in existing:
                chosen.add(f"{parts[1]}/{parts[2]}")
    selection.items = sorted(existing if selection.everything else chosen)
    return selection


def changed_paths(base: str, head: str) -> list[str] | None:
    """Files changed between two commits; None when git cannot tell (then test everything)."""
    result = subprocess.run(["git", "diff", "--name-only", base, head], capture_output=True,
                            text=True, encoding="utf-8", check=False)  # fmt: skip
    if result.returncode != 0:
        return None
    return [line for line in result.stdout.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="commit to compare with")
    parser.add_argument("--head", default="HEAD", help="commit under test (default HEAD)")
    parser.add_argument("--everything", action="store_true", help="select every item")
    parser.add_argument("--github-output", type=Path, help="append name=value lines here")
    args = parser.parse_args(argv)
    existing = existing_items()
    paths = None if args.everything or not args.base else changed_paths(args.base, args.head)
    selection = select(list(SHARED[:1]) if paths is None else paths, existing)
    lines = selection.github_output()
    print("\n".join(lines))
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
