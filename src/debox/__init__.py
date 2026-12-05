"""debox: a portable data engineering toolbox."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("debox")
except PackageNotFoundError:  # running from a source tree without install
    __version__ = "0.0.0"

from debox.api import run, session  # noqa: E402  (needs __version__ defined first)
from debox.items.facade import Items  # noqa: E402
from debox.lake.facade import Datasets  # noqa: E402
from debox.storage.config import LakeConfig, ProjectConfig  # noqa: E402
from debox.storage.facade import Storage  # noqa: E402
from debox.workbench.facade import OperationError, Workspace  # noqa: E402

__all__ = [
    "Datasets",
    "Items",
    "LakeConfig",
    "ProjectConfig",
    "Storage",
    "OperationError",
    "Workspace",
    "__version__",
    "run",
    "session",
]
