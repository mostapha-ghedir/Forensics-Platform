import json
from pathlib import Path

FORMAT = "dfp-synthetic-memory-1"


def write_scenario(path: Path, **parts) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"format": FORMAT, **parts}), encoding="utf-8")
    return path


BASE_PROCS = [
    {
        "pid": 4,
        "ppid": 0,
        "name": "System",
        "create_time": "2026-01-01T00:00:00Z",
        "eprocess_addr": 4096,
    },
    {
        # real Windows: services.exe and lsass.exe are children of wininit.exe, not of System
        "pid": 500,
        "ppid": 4,
        "name": "wininit.exe",
        "create_time": "2026-01-01T00:00:02Z",
        "eprocess_addr": 6144,
        "image_path": r"C:\Windows\System32\wininit.exe",
    },
    {
        "pid": 600,
        "ppid": 500,
        "name": "services.exe",
        "create_time": "2026-01-01T00:00:05Z",
        "eprocess_addr": 8192,
        "image_path": r"C:\Windows\System32\services.exe",
    },
    {
        "pid": 700,
        "ppid": 600,
        "name": "svchost.exe",
        "create_time": "2026-01-01T00:00:10Z",
        "eprocess_addr": 12288,
        "image_path": r"C:\Windows\System32\svchost.exe",
    },
]
