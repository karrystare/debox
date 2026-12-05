"""``LakeConfig`` and ``ProjectConfig``: what a lake or project is created with.

The same fields are CLI flags, ``storage.create`` params and the scope's own file:
``lake.toml`` (owned by debox, a readable mirror of the scope record) or the project's
``pyproject.toml`` (owned by the user once created).
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError

LAKE_TOML = "lake.toml"
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
TASK_NAME = re.compile(r"^[A-Za-z0-9_-]{1,100}$")
PYTHON = re.compile(r"^3\.\d{1,2}$")
PROJECT_FOLDERS = ("inputs", "outputs", "notebooks")
OS_LITTER = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})  # written by file browsers
GITIGNORE = "inputs/\noutputs/\n.venv/\n__pycache__/\n.ipynb_checkpoints/\n"


@dataclass(frozen=True)
class LakeConfig:
    alias: str | None = None
    classification: str | None = None
    purpose: str | None = None


@dataclass(frozen=True)
class ProjectConfig:
    python: str = "3.12"
    dependencies: tuple[str, ...] = ()
    tasks: Mapping[str, str] = field(default_factory=dict)
    env: Mapping[str, str] = field(default_factory=dict)
    secrets: Mapping[str, str] = field(default_factory=dict)  # env prefix -> vault profile
    purpose: str | None = None
    classification: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.python, str) or not PYTHON.fullmatch(self.python):
            raise _invalid("python must look like 3.12")
        deps = self.dependencies
        if isinstance(deps, str) or not all(isinstance(d, str) and d.strip() for d in deps):
            raise _invalid("dependencies must be a list of requirement strings")
        object.__setattr__(self, "dependencies", tuple(d.strip() for d in deps))
        for label, table, pattern in (
            ("task", self.tasks, TASK_NAME),
            ("env", self.env, ENV_NAME),
            ("secrets", self.secrets, ENV_NAME),
        ):
            if not isinstance(table, Mapping):
                raise _invalid(f"{label} must be a table of names to strings")
            for key, value in table.items():
                if not isinstance(key, str) or not pattern.fullmatch(key):
                    raise _invalid(f"{label} name {key!r} is not valid")
                if not isinstance(value, str):
                    raise _invalid(f"{label} {key} must be a string")
            object.__setattr__(self, label if label != "task" else "tasks", dict(table))
        check_env_names(self.env, self.secrets, "INVALID_PARAMS")
        for text in (self.purpose or "", *self.dependencies, *self.tasks.values(),
                     *self.env.values(), *self.secrets.values()):  # fmt: skip
            if not isinstance(text, str) or _SURROGATE.search(text):
                raise _invalid("text must be valid Unicode (no lone surrogates)")


_SURROGATE = re.compile("[\ud800-\udfff]")


def check_env_names(env: Mapping[str, str], secrets: Mapping[str, str], code: str) -> None:
    """Names a project may set: not debox's own (``DEBOX_*``, ``UV_*``) or the allow-listed
    system ones storage run passes through (``PATH``, ``HOME`` ...), and no secret prefix
    that could overwrite another prefix's or an env variable's names."""
    from .project import ENV_ALLOW

    for name in [*env, *secrets]:
        if name.upper().startswith(("DEBOX_", "UV_")) or name.upper() in ENV_ALLOW:
            raise _invalid(f"{name} is reserved; choose another name", code)
    for prefix in secrets:  # a prefix makes <PREFIX>_<KEY> names: check what they can become
        start = prefix.upper() + "_"
        if (
            "DEBOX_".startswith(start)
            or "UV_".startswith(start)
            or start.startswith(("DEBOX_", "UV_"))
        ) or any(name.startswith(start) for name in ENV_ALLOW):
            raise _invalid(f"secret prefix {prefix} could set reserved variables", code)
        clash = [n for n in [*env, *secrets] if n != prefix and n.upper().startswith(start)]
        if clash:
            raise _invalid(f"secret prefix {prefix} would overwrite {', '.join(clash)}", code)


def toml_str(value: str) -> str:
    """A TOML basic string. JSON escaping is TOML-compatible except for DEL, which TOML
    requires escaped too."""
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def from_params(cls: type, params: Mapping[str, Any]) -> Any:
    """A config from operation params; keys the config does not have are ignored here."""
    names = {f.name for f in fields(cls)}
    values = {k: v for k, v in params.items() if k in names and v is not None}
    if "dependencies" in values and isinstance(values["dependencies"], list):
        values["dependencies"] = tuple(values["dependencies"])
    return cls(**values)


def lake_toml(record: Mapping[str, Any]) -> str:
    lines = ["# Written by debox: this folder is a lake. Change it with debox storage mark."]
    for key in ("alias", "classification", "purpose"):
        if record.get(key):
            lines.append(f"{key} = {toml_str(record[key])}")
    return "\n".join(lines) + "\n"


def read_lake_toml(root: Path) -> dict[str, Any] | None:
    try:
        return tomllib.loads((root / LAKE_TOML).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None


def project_files(name: str, config: ProjectConfig) -> dict[str, str]:
    """The files of a new project, relative path -> text."""
    dist = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower() or "project"
    package = dist.replace("-", "_")
    if package[0].isdigit():
        package = "p_" + package
    purpose = " ".join((config.purpose or "").split())
    lines = [
        "[project]",
        f"name = {toml_str(dist)}",
        'version = "0.1.0"',
        f"description = {toml_str(purpose)}",
        f'requires-python = ">={config.python}"',
        "dependencies = [" + ", ".join(toml_str(d) for d in config.dependencies) + "]",
    ]
    for table, values in (
        ("tool.debox.tasks", config.tasks),
        ("tool.debox.env", config.env),
        ("tool.debox.secrets", config.secrets),
    ):
        lines += ["", f"[{table}]"]
        lines += [f"{k} = {toml_str(v)}" for k, v in values.items()]
    pyproject = "\n".join(lines) + "\n"
    tomllib.loads(pyproject)  # every value was escaped; this must never fail
    files = {
        "pyproject.toml": pyproject,
        ".python-version": config.python + "\n",
        ".gitignore": GITIGNORE,
        "README.md": f"# {name}\n\n{purpose or 'What this project is for.'}\n",
        f"src/{package}/__init__.py": f'"""{name}."""\n',
    }
    return files


def project_settings(root: Path) -> dict[str, dict[str, str]]:
    """``[tool.debox.env]`` and ``[tool.debox.secrets]`` from the project's pyproject.toml."""
    try:
        meta = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except OSError:
        return {"env": {}, "secrets": {}}
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:  # never run without settings
        raise _invalid(f"pyproject.toml can't be read: {exc}", "BAD_PROJECT") from exc
    tool = meta.get("tool", {}).get("debox", {})
    out: dict[str, dict[str, str]] = {}
    for key in ("env", "secrets"):
        table = tool.get(key, {})
        if not isinstance(table, dict):
            raise _invalid(f"[tool.debox.{key}] in pyproject.toml must be a table", "BAD_PROJECT")
        bad = [k for k, v in table.items() if not ENV_NAME.fullmatch(k) or not isinstance(v, str)]
        if bad:
            raise _invalid(
                f"[tool.debox.{key}] in pyproject.toml: {', '.join(sorted(bad))} must be "
                "variable names set to strings",
                "BAD_PROJECT",
            )
        out[key] = dict(table)
    check_env_names(out["env"], out["secrets"], "BAD_PROJECT")
    return out


def _invalid(message: str, code: str = "INVALID_PARAMS") -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
