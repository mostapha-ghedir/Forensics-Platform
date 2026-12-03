#!/usr/bin/env python3
"""Environment check. Exit 1 only for problems that stop dfp from running; optional items warn."""

from __future__ import annotations

import importlib
import importlib.metadata as md
import platform
import shutil
import sys

failures = 0


def line(ok: bool | None, label: str, detail: str = "") -> None:
    global failures
    mark = {True: "ok  ", False: "FAIL", None: "warn"}[ok]
    if ok is False:
        failures += 1
    print(f"  [{mark}] {label}" + (f": {detail}" if detail else ""))


def main() -> int:
    print(f"python {platform.python_version()} on {platform.platform()}")
    line(sys.version_info >= (3, 12), "Python >= 3.12", platform.python_version())
    for mod in ("duckdb", "pyarrow", "pydantic", "yaml", "fastapi", "uvicorn"):
        try:
            m = importlib.import_module(mod)
            line(True, mod, getattr(m, "__version__", ""))
        except ImportError as exc:
            line(False, mod, f"not installed ({exc})")
    try:
        import duckdb

        line(duckdb.connect().execute("SELECT 42").fetchone() == (42,), "duckdb executes SQL")
    except Exception as exc:  # noqa: BLE001
        line(False, "duckdb executes SQL", str(exc))
    try:
        from dfp.core.plugins import PluginRegistry, discover_packs

        packs = discover_packs()
        reg = PluginRegistry.from_packs(packs)
        line(bool(packs), "dfp packs discovered", ", ".join(p.name for p in packs) or "none")
        line(len(reg.all()) > 0, "plugins loaded", f"{len(reg.all())} manifests")
    except Exception as exc:  # noqa: BLE001
        line(False, "dfp plugins", f"{type(exc).__name__}: {exc}")
    line(None if not shutil.which("git") else True, "git", shutil.which("git") or "not found")
    try:
        line(True, "volatility3 (optional)", md.version("volatility3"))
    except md.PackageNotFoundError:
        line(None, "volatility3 (optional)", "not installed: run ./run.sh setup --with-volatility")
    print("result:", "NOT READY" if failures else "ready")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
