"""Which toolkit items a change touches, so CI tests and bundles only those.

    uv run python template/changed_items.py --base <sha> --head <sha> [--github-output FILE]
    uv run python template/changed_items.py --everything [--github-output FILE]

    uv run python template/changed_items.py --base <sha> --live-workflow <toolkit-live.yml>

An item is a folder under tools/ or utils/. A change inside an item selects that item. A
change to code every item shares (the kit package, the test harness, this script, the kit
workflow) selects everything, and the kit's own tests too. kit_common.py selects every tool
and kit_util.py every utility, because their blocks are copied into each script. Changes
outside the toolkit select nothing.

Some shared files select only the items they affect, when git can show both versions:

- a test helper module in tests/ (s3_fixtures.py, ...) selects the items whose tests import it;
- uv.lock selects the items that depend, directly or through other packages, on a package
  whose version or dependencies changed (adding a library for a new item selects that item);
- pyproject.toml selects nothing more when only its [dependency-groups] changed (uv.lock
  carries the effect).

With --live-workflow it also names the live-check jobs to run: the jobs that run a selected
item, and the jobs whose own text changed.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

TOOLKIT_DIR = Path(__file__).resolve().parents[1]
KINDS = ("tools", "utils")
# Paths (relative to the repository) whose change means every item must be tested again.
SHARED = (
    "toolkit/src/",
    "toolkit/tests/tool_harness.py",
    "toolkit/tests/conftest.py",
    "toolkit/conftest.py",
    "toolkit/template/changed_items.py",
    ".github/workflows/toolkit.yml",
)
PYPROJECT, LOCK, TESTS = "toolkit/pyproject.toml", "toolkit/uv.lock", "toolkit/tests/"
BLOCKS = {"toolkit/template/kit_common.py": "tools", "toolkit/template/kit_util.py": "utils"}
LIVE_CALL = re.compile(r"(?:live\.sh\"?|\$live\"?)\s+([a-z0-9_]+)")
JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$", re.MULTILINE)


@dataclass
class Facts:
    """What git can tell beyond the changed paths. Unknown facts select everything."""

    helper_users: dict[str, set[str]] = field(default_factory=dict)  # tests/x.py -> items
    lock_items: set[str] | None = None  # items a uv.lock change touches
    pyproject_deps_only: bool = False  # pyproject.toml changed only in [dependency-groups]


@dataclass
class Selection:
    everything: bool = False
    framework: bool = False
    items: list[str] = field(default_factory=list)
    kit: bool = False  # anything under toolkit/ changed (docs and README notes included)
    live: list[str] | None = None  # live-check jobs to run, when asked for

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
        ] + ([] if self.live is None else [f"live= {' '.join(self.live)} "])


def existing_items(toolkit: Path = TOOLKIT_DIR) -> set[str]:
    return {f"{kind}/{path.name}" for kind in KINDS for path in (toolkit / kind).iterdir()
            if (path / "pyproject.toml").is_file()}  # fmt: skip


def select(paths: list[str], existing: set[str], facts: Facts | None = None) -> Selection:
    facts = facts or Facts()
    selection = Selection()
    chosen: set[str] = set()
    for path in paths:
        path = path.replace("\\", "/")
        if path.startswith(SHARED) or (path == PYPROJECT and not facts.pyproject_deps_only):
            selection.everything = selection.framework = True
        elif path == LOCK:
            selection.framework = True
            if facts.lock_items is None:
                selection.everything = True
            else:
                chosen |= facts.lock_items & existing
        elif path.startswith(TESTS):
            selection.framework = True
            chosen |= facts.helper_users.get(path, set()) & existing
        if path in BLOCKS:
            chosen |= {item for item in existing if item.startswith(BLOCKS[path] + "/")}
        if path.startswith("toolkit/"):
            selection.kit = True
            parts = path.split("/")
            if len(parts) > 3 and parts[1] in KINDS and f"{parts[1]}/{parts[2]}" in existing:
                chosen.add(f"{parts[1]}/{parts[2]}")
    selection.items = sorted(existing if selection.everything else chosen)
    return selection


def item_dependencies(toolkit: Path = TOOLKIT_DIR) -> dict[str, set[str]]:
    """Each item's direct dependencies, by normalized package name."""
    found = {}
    for item in existing_items(toolkit):
        project = tomllib.loads((toolkit / item / "pyproject.toml").read_text(encoding="utf-8"))
        specs = project.get("project", {}).get("dependencies", [])
        found[item] = {package_name(spec) for spec in specs}
    return found


def package_name(spec: str) -> str:
    name = re.match(r"[A-Za-z0-9._-]+", spec.strip())
    return re.sub(r"[-_.]+", "-", name.group(0)).lower() if name else ""


def lock_packages(text: str) -> dict[str, tuple[str, frozenset[str]]]:
    """uv.lock -> {package: (version, its dependencies)}."""
    packages = {}
    for package in tomllib.loads(text).get("package", []):
        deps = frozenset(package_name(d["name"]) for d in package.get("dependencies", []))
        packages[package_name(package["name"])] = (str(package.get("version", "")), deps)
    return packages


def lock_changes(old: str, new: str) -> set[str]:
    """Packages that changed, and every package that depends on one of them."""
    before, after = lock_packages(old), lock_packages(new)
    changed = {name for name in before.keys() | after.keys() if before.get(name) != after.get(name)}
    users: dict[str, set[str]] = {}
    for name, (_, deps) in after.items():
        for dep in deps:
            users.setdefault(dep, set()).add(name)
    pending = list(changed)
    while pending:
        for user in users.get(pending.pop(), ()):
            if user not in changed:
                changed.add(user)
                pending.append(user)
    return changed


def lock_items(old: str, new: str, dependencies: dict[str, set[str]]) -> set[str]:
    changed = lock_changes(old, new)
    return {item for item, deps in dependencies.items() if deps & changed}


def deps_only(old: str, new: str) -> bool:
    """True when two pyproject.toml texts differ only in [dependency-groups]."""
    before, after = tomllib.loads(old), tomllib.loads(new)
    before.pop("dependency-groups", None)
    after.pop("dependency-groups", None)
    return before == after


def helper_users(toolkit: Path = TOOLKIT_DIR) -> dict[str, set[str]]:
    """tests/<helper>.py -> the items whose tests import that helper."""
    helpers = {path.stem for path in (toolkit / "tests").glob("*.py")
               if not path.name.startswith(("test_", "conftest"))}  # fmt: skip
    users: dict[str, set[str]] = {}
    for item in existing_items(toolkit):
        for test in (toolkit / item / "tests").glob("*.py"):
            text = test.read_text(encoding="utf-8")
            for helper in helpers:
                if re.search(rf"^\s*(?:from|import)\s+{helper}\b", text, re.MULTILINE):
                    users.setdefault(f"toolkit/tests/{helper}.py", set()).add(item)
    return users


def live_jobs(text: str) -> dict[str, str]:
    """A live-check workflow -> {job: its text}; the part before the jobs is under ""."""
    head, _, body = text.partition("\njobs:\n")
    parts = JOB.split(body)
    jobs = {"": head}
    for name, block in zip(parts[1::2], parts[2::2], strict=True):
        jobs[name] = block
    return jobs


def pick_live(selection: Selection, new: str, old: str | None) -> list[str]:
    """The jobs that run a selected item or whose text changed; all of them when unsure."""
    jobs = live_jobs(new)
    names = sorted(name for name, text in jobs.items() if name and "needs: changes" in text)
    if selection.everything or old is None:
        return names
    before = live_jobs(old)
    others = [name for name in jobs.keys() | before.keys() if name not in names]
    if any(before.get(name) != jobs.get(name) for name in others):
        return names  # the triggers or the picking job changed
    wanted = set(selection.names())
    return [
        name
        for name in names
        if before.get(name) != jobs[name] or wanted & set(LIVE_CALL.findall(jobs[name]))
    ]


def show(commit: str, path: str) -> str | None:
    """A file's text at a commit; None when git cannot show it."""
    result = subprocess.run(["git", "show", f"{commit}:{path}"], capture_output=True,
                            text=True, encoding="utf-8", check=False)  # fmt: skip
    return result.stdout if result.returncode == 0 else None


def gather_facts(base: str, head: str, paths: list[str]) -> Facts:
    facts = Facts(helper_users=helper_users())
    if LOCK in paths:
        old, new = show(base, LOCK), show(head, LOCK)
        if old is not None and new is not None:
            facts.lock_items = lock_items(old, new, item_dependencies())
    if PYPROJECT in paths:
        old, new = show(base, PYPROJECT), show(head, PYPROJECT)
        facts.pyproject_deps_only = old is not None and new is not None and deps_only(old, new)
    return facts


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
    parser.add_argument("--live-workflow", help="also pick the jobs of this live-check workflow")
    args = parser.parse_args(argv)
    existing = existing_items()
    paths = None if args.everything or not args.base else changed_paths(args.base, args.head)
    if paths is None:
        selection = select(list(SHARED[:1]), existing)
    else:
        selection = select(paths, existing, gather_facts(args.base, args.head, paths))
    if args.live_workflow:
        workflow = args.live_workflow.replace("\\", "/")
        new = Path(workflow).read_text(encoding="utf-8")
        old = None if paths is None else show(args.base, workflow)
        selection.live = pick_live(selection, new, old)
    lines = selection.github_output()
    print("\n".join(lines))
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
