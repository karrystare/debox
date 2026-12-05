"""Recipes (``recipe.*``): a materialized result, saved as steps that can run headless.

``recipe.save NAME --from DATASET@N`` walks that version's lineage inside its workspace:
every input that was itself materialized there becomes an earlier step, and every other
input (an extract, a scope file view) becomes a recipe input, pinned to its version or
``latest``. ``recipe.run`` re-attaches the inputs and re-materializes each step, adding
``recipe = {name, sha256}`` to every manifest it writes.

Recipes live in ``<home>/recipes/<name>.toml`` (primary state).
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar

from debox.contracts import DatasetManifest, ErrorCategory
from debox.contracts.manifest import MANIFEST_FILENAME, sha256_file
from debox.datasets.publish import DATASET_NAME
from debox.datasets.registry import DatasetIndex
from debox.registry.db import open_registry
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.state.guard import ensure_outside_worktree
from debox.state.inventory import PRIMARY, StateItem

from .handlers import attach_views, check_variables, materialize
from .workspace import Workspace, to_toml

STATE_ITEMS = (StateItem("recipes", PRIMARY, "dir", "saved recipes"),)
MATERIALIZE = "ws.materialize"


def recipe_path(home, name: str):
    if not isinstance(name, str) or not DATASET_NAME.match(name):
        raise _invalid(
            "BAD_RECIPE_NAME",
            "Recipe names are 1-100 characters of lowercase a-z, 0-9, '_', '.' or '-'.",
        )
    return ensure_outside_worktree(home) / "recipes" / f"{name}.toml"


def build(index: DatasetIndex, ref: str, latest: set[str]) -> dict[str, Any]:
    """The recipe document for a materialized version (see the module docstring)."""
    top, _ = _load(index, index.resolve(ref, include_expired=True)["version_id"])
    if top.tool != MATERIALIZE:
        raise _invalid("NOT_MATERIALIZED", f"{top.version_id} was not made by ws.materialize.")
    workspace = top.source.connection.removeprefix("workspace:")
    ws = Workspace(index.home, workspace)
    pins = ws.load()["inputs"]
    view_of = {spec.get("version_id"): view for view, spec in pins.items()}
    steps: list[dict[str, Any]] = []
    inputs: dict[str, dict[str, str]] = {}
    seen: set[str] = set()

    def walk(manifest: DatasetManifest) -> None:
        for input_id in manifest.source.input_version_ids:
            if input_id in seen:
                continue
            seen.add(input_id)
            child, _ = _load(index, input_id)
            if child.tool == MATERIALIZE and child.source.connection == top.source.connection:
                walk(child)
                continue
            view = view_of.get(input_id, _view(child.dataset))
            pin = "latest" if view in latest or "*" in latest else f"pinned:{input_id}"
            inputs[view] = {"dataset": child.dataset, "use": pin}
        sql_file = ws.dir / "queries" / f"{manifest.source.query_hash}.sql"
        try:
            sql = sql_file.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise _invalid(
                "QUERY_MISSING", f"The SQL of {manifest.version_id} is not in the workspace."
            ) from exc
        steps.append(
            {
                "dataset": manifest.dataset,
                "view": view_of.get(manifest.version_id, _view(manifest.dataset)),
                "sql": sql,
            }
        )

    walk(top)
    unknown = latest - set(inputs) - {"*"}
    if unknown:
        raise _invalid("INVALID_PARAMS", f"Not recipe inputs: {', '.join(sorted(unknown))}")
    return {
        "workspace": workspace,
        "from": top.version_id,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "outputs": [s["dataset"] for s in steps],
        "steps": steps,
        "inputs": inputs,
    }


class RecipeHandler(Handler):
    safety_tier = "S0"  # local files only
    requires: ClassVar[frozenset[str]] = frozenset()
    accepts: ClassVar[frozenset[str]] = frozenset()

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.requires - self.accepts
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"{self.name} does not accept: {_names(unknown)}")
        missing = self.requires - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"{self.name} needs: {_names(missing)}")
        self.home = paths.home(self.context.settings)
        return self.run(params, request)

    def run(self, params: Mapping[str, Any], request: Request) -> Outcome:
        raise NotImplementedError

    def load(self, name: str) -> tuple[dict[str, Any], str]:
        path = recipe_path(self.home, name)
        try:
            return tomllib.loads(path.read_text(encoding="utf-8")), sha256_file(path)
        except FileNotFoundError as exc:
            raise _invalid("RECIPE_NOT_FOUND", f"No recipe {name!r}.") from exc


class SaveHandler(RecipeHandler):
    """Save how ``from`` (a ``ws.materialize`` result) was made, as a recipe."""

    name = "recipe.save"
    requires = frozenset({"name", "from"})
    accepts = frozenset({"latest", "params", "replace"})

    def run(self, params, request):
        path = recipe_path(self.home, params["name"])
        if path.exists() and not params.get("replace"):
            raise _invalid("RECIPE_EXISTS", f"Recipe {params['name']!r} exists; pass replace.")
        latest = params.get("latest", [])
        if not isinstance(latest, list | tuple) or not all(isinstance(v, str) for v in latest):
            raise _invalid("INVALID_PARAMS", "latest must be a list of input view names, or ['*']")
        con = open_registry(self.home)
        try:
            document = build(DatasetIndex(con, self.home), params["from"], set(latest))
        finally:
            con.close()
        document = {
            "name": params["name"],
            **document,
            "params": check_variables(params.get("params", {})),
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".toml.tmp")
        tmp.write_text(to_toml(document), encoding="utf-8")
        tmp.replace(path)
        return Outcome(
            metrics={"steps": len(document["steps"]), "inputs": len(document["inputs"])},
            report={**document, "path": str(path)},
        )


class RunHandler(RecipeHandler):
    """Re-attach the inputs and re-materialize every step, headless."""

    name = "recipe.run"
    requires = frozenset({"name"})
    accepts = frozenset({"params"})

    def run(self, params, request):
        recipe, digest = self.load(params["name"])
        variables = {**recipe.get("params", {}), **check_variables(params.get("params", {}))}
        ws = Workspace(self.home, recipe["workspace"])
        if not ws.exists():
            raise _invalid("WORKSPACE_NOT_FOUND", f"No workspace {ws.name!r}.")
        definition = ws.load()
        con = open_registry(self.home)
        try:
            index = DatasetIndex(con, self.home)
            for view, spec in recipe.get("inputs", {}).items():
                ref = (
                    spec["use"].removeprefix("pinned:")
                    if spec["use"] != "latest"
                    else (spec["dataset"])
                )
                version = index.resolve(ref, include_expired=spec["use"] != "latest")
                pin = {"dataset": version["dataset"], "version_id": version["version_id"]}
                attach_views(ws, {view: pin}, verify=False)
                definition["inputs"][view] = pin
        finally:
            con.close()
        ws.save(definition)
        made = []
        for n, step in enumerate(recipe["steps"], 1):
            out = materialize(
                ws,
                sql=step["sql"],
                dataset=step["dataset"],
                view=step["view"],
                run_id=request.run_id,
                variables=variables,
                recipe={"name": params["name"], "sha256": digest},
            )
            made.append(out.report["version_id"])
            self.context.progress(steps=n)
        return Outcome(
            metrics={"steps": len(made)},
            report={"recipe": params["name"], "sha256": digest, "versions": made},
        )


class ListHandler(RecipeHandler):
    name = "recipe.list"

    def run(self, params, request):
        rows = []
        for path in sorted((self.home / "recipes").glob("*.toml")):
            recipe = tomllib.loads(path.read_text(encoding="utf-8"))
            rows.append(
                {
                    "name": path.stem,
                    "workspace": recipe.get("workspace"),
                    "outputs": recipe.get("outputs", []),
                }
            )
        return Outcome(metrics={"recipes": len(rows)}, report={"recipes": rows})


class ShowHandler(RecipeHandler):
    name = "recipe.show"
    requires = frozenset({"name"})

    def run(self, params, request):
        recipe, digest = self.load(params["name"])
        return Outcome(report={**recipe, "sha256": digest})


HANDLERS = (SaveHandler, RunHandler, ListHandler, ShowHandler)


def _load(index: DatasetIndex, version_id: str) -> tuple[DatasetManifest, Any]:
    version = index.resolve(version_id, include_expired=True)
    directory = index.home / version["path"]
    return DatasetManifest.load(directory / MANIFEST_FILENAME), directory


def _view(name: str) -> str:
    return "".join(c if c.isalnum() or c == "_" else "_" for c in name.lower())


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
