"""Run Volatility 3 as a SEPARATE PROCESS through its command line and parse its JSON output.

Why a subprocess and not `import volatility3`: (1) crash/timeout isolation, (2) the Volatility
Software License question stays at a process boundary (see docs/agent/LEARNINGS.md).

Verified against volatility3 2.28.2 (pip): the CLI exits with code 1 and prints requirement errors
on stdout when the image/symbols are unusable; `-r json` is a supported renderer.
NOT verified: output on a real Windows image (no image was available during development).
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


class Vol3Error(RuntimeError):
    pass


def vol_command() -> list[str]:
    """DFP_VOL3 (e.g. 'python C:\\tools\\vol.py') wins, then `vol` on PATH, then the module."""
    env = os.environ.get("DFP_VOL3")
    if env:
        return shlex.split(env, posix=os.name != "nt")
    for name in ("vol", "vol3", "volatility3"):
        exe = shutil.which(name)
        if exe:
            return [exe]
    return [sys.executable, "-c", "from volatility3.cli import main; main()"]


def _flatten(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        children = row.get("__children") or []
        out.append({k: v for k, v in row.items() if k != "__children"})
        out.extend(_flatten(children))
    return out


def parse_output(text: str) -> list[dict[str, Any]]:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return _flatten([r for r in data if isinstance(r, dict)])
    except json.JSONDecodeError:
        pass
    rows = []
    for line in text.splitlines():  # jsonl fallback
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return _flatten(rows)


def _clean_env() -> dict[str, str]:
    """Remove MSYS2/Cygwin environment variables that cause buffer/crash issues on Windows."""
    if os.name != "nt":
        return os.environ.copy()
    # Variables that cause Cygwin/MSYS2 subprocess issues
    bad_vars = {
        "MSYSTEM",
        "MSYS2_PATH_TYPE",
        "CHERE_INVOKING",
        "TERM",
        "MSYS",
        "CYGWIN",
        "ORIGINAL_TEMP",
        "ORIGINAL_TMP",
    }
    env = os.environ.copy()
    for v in bad_vars:
        env.pop(v, None)
    # Ensure clean PATH without MSYS2 paths
    path = env.get("PATH", "")
    if "/usr/bin" in path or "/mingw64/bin" in path:
        # Keep only Windows paths
        parts = [p for p in path.split(os.pathsep) if not ("/usr/" in p or "/mingw" in p)]
        env["PATH"] = os.pathsep.join(parts)
    # Add flags to disable path conversion if somehow still in MSYS2
    env.setdefault("MSYS_NO_PATHCONV", "1")
    env.setdefault("MSYS2_ARG_CONV_EXCL", "*")
    return env


def run_plugin(
    image: str,
    plugin: str,
    *,
    out_dir: Path,
    timeout: float = 300,
    extra_args: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [*vol_command(), "-q", "-r", "json", "-f", image, plugin, *extra_args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=out_dir,
            check=False,
            env=_clean_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise Vol3Error(f"{plugin} exceeded {timeout}s") from exc
    except OSError as exc:
        raise Vol3Error(f"cannot start Volatility 3 ({exc}); set DFP_VOL3 or install it") from exc
    if proc.returncode != 0:
        tail = (proc.stdout + proc.stderr).strip().splitlines()[-6:]
        raise Vol3Error(f"{plugin} failed (exit {proc.returncode}): " + " | ".join(tail))
    try:
        return parse_output(proc.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        raise Vol3Error(f"{plugin}: unparseable output ({exc})") from exc
