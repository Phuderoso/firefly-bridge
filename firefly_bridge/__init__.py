"""Compatibility import path: ``firefly_bridge`` is now ``firefly_nexus.bridge``.

firefly-bridge 0.12.1 is a compatibility package. It installs firefly-nexus (>= 0.3.0, < 0.3.1),
which ships the engine, and makes every old import keep working::

    import firefly_bridge            # same objects as firefly_nexus.bridge
    from firefly_bridge.envelope import load_key
    import firefly_bridge.local_mcp

Submodules resolve to the very same module objects as ``firefly_nexus.bridge.<name>``,
so ``firefly_bridge.x is firefly_nexus.bridge.x`` and patching either name patches both.
Importing ``firefly_bridge`` emits a DeprecationWarning (hidden by default).
"""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import sys
import warnings
from importlib.metadata import PackageNotFoundError, version

_TARGET = "firefly_nexus.bridge"
_PREFIX = "firefly_bridge."
_LOCAL = {"__main__", "_compat"}

try:
    __dist_version__ = version("firefly-bridge")
except PackageNotFoundError:  # pragma: no cover - source checkout without install
    __dist_version__ = "0.12.1"
# Same runtime version as the engine (firefly_nexus.bridge.__version__), as in <= 0.11.
__version__ = importlib.import_module(_TARGET).__version__

__all__ = ["Bridge", "Receipt", "__version__"]

def _called_from_console_script() -> bool:
    """True inside the generated launchers (firefly-bridge, channel-*): they are commands, not imports."""
    try:
        caller = sys._getframe(1)
        while caller is not None and caller.f_globals.get("__name__") != "__main__":
            caller = caller.f_back
        if caller is None or caller.f_globals.get("__name__") != "__main__":
            return False
        from pathlib import Path

        name = Path(caller.f_globals.get("__file__", "")).name
        return name in {"firefly-bridge", "channel", "channel-gh", "channel-keygen", "channel-knock", "channel-call"}
    except Exception:  # noqa: BLE001
        return False


if not _called_from_console_script():
  warnings.warn(
      "firefly_bridge is deprecated: it is now firefly_nexus.bridge (Firefly Nexus). "
      "The firefly_bridge import path keeps working for compatibility.",
      DeprecationWarning,
      stacklevel=2,
  )


class _AliasLoader(importlib.abc.Loader):
    def __init__(self, target: str) -> None:
        self.target = target

    def create_module(self, spec):  # noqa: ANN001, ANN201
        return importlib.import_module(self.target)

    def exec_module(self, module) -> None:  # noqa: ANN001
        return None

    def get_code(self, fullname):  # noqa: ANN001, ANN201 - lets `python -m firefly_bridge[.mod]` run
        target_spec = importlib.util.find_spec(self.target)
        loader = getattr(target_spec, "loader", None)
        if loader is None or not hasattr(loader, "get_code"):
            return None
        return loader.get_code(self.target)

    def is_package(self, fullname) -> bool:  # noqa: ANN001
        target_spec = importlib.util.find_spec(self.target)
        return bool(target_spec and target_spec.submodule_search_locations is not None)


class _AliasFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):  # noqa: ANN001, ANN201
        if not fullname.startswith(_PREFIX):
            return None
        if fullname[len(_PREFIX):].split(".", 1)[0] in _LOCAL:
            return None  # compatibility modules that live in this package
        mapped = _TARGET + fullname[len("firefly_bridge"):]
        try:
            target_spec = importlib.util.find_spec(mapped)
        except (ImportError, AttributeError, ValueError):
            return None
        if target_spec is None:
            return None
        is_pkg = target_spec.submodule_search_locations is not None
        spec = importlib.machinery.ModuleSpec(fullname, _AliasLoader(mapped), is_package=is_pkg)
        return spec


if not any(type(f).__name__ == "_AliasFinder" and type(f).__module__ == __name__ for f in sys.meta_path):
    sys.meta_path.insert(0, _AliasFinder())


def __getattr__(name: str):
    if name.startswith("__") and name.endswith("__"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    target = importlib.import_module(_TARGET)
    if hasattr(target, name):
        value = getattr(target, name)
        if name != "__version__":
            globals()[name] = value
        return value
    try:
        return importlib.import_module(f"{_TARGET}.{name}")
    except ModuleNotFoundError as e:
        if e.name != f"{_TARGET}.{name}":
            raise
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None


def __dir__():
    target = importlib.import_module(_TARGET)
    return sorted(set(globals()) | set(dir(target)) | set(__all__))
