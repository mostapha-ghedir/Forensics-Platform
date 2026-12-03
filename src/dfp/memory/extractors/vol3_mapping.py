"""Pure functions: Volatility 3 JSON rows -> canonical row dicts.

Column names come from the plugin sources of volatility3 2.28.2 (pslist, cmdline, netscan,
handles, vadinfo, vadyarascan). Value conventions (hex as int or string, 'N/A', timezone suffix)
are handled defensively but are UNVERIFIED on real images: confirm in Phase 0.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

_EMPTY = {None, "", "N/A", "-", "Disabled", "None"}
_EXE_PATH = re.compile(r"^([A-Za-z]:\\.*?\.exe)(?=\s|$)", re.IGNORECASE)
_PID_IN_NAME = re.compile(r"\bPid\s+(\d+)", re.IGNORECASE)
PAGE = 0x1000


def to_int(value: Any) -> int | None:
    if value in _EMPTY:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)  # handles '0x1f' and '31'
    except ValueError:
        return None


def clean(value: Any) -> Any:
    return None if value in _EMPTY else value


def _first(r: dict, *names: str) -> Any:
    """First non-empty value among the candidate column names (real name first)."""
    for n in names:
        v = r.get(n)
        if v not in _EMPTY:
            return v
    return None


def _safe_time(value: Any) -> str | None:
    """ISO-8601 text when parseable, else None: one bad timestamp must not fail an extractor."""
    v = clean(value)
    if v is None:
        return None
    try:
        datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return str(v)


def image_path_from_cmdline(args: str | None) -> str | None:
    """The path the process *claims* to run from (first cmdline token). Attacker-controlled:
    treat as a hint, never as proof of what is on disk."""
    if not args:
        return None
    args = args.strip()
    if args.startswith('"'):
        end = args.find('"', 1)
        return args[1:end] if end > 1 else None
    m = _EXE_PATH.match(args)
    return m.group(1) if m else None


def map_processes(pslist: list[dict], cmdline: list[dict]) -> list[dict]:
    args_by_pid = {to_int(r.get("PID")): clean(r.get("Args")) for r in cmdline}
    rows = []
    for r in pslist:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        args = args_by_pid.get(pid)
        # Use Offset(V) as eprocess_addr when present
        eprocess = to_int(r.get("Offset(V)") or r.get("Offset"))
        rows.append(
            {
                "pid": pid,
                "ppid": to_int(r.get("PPID")),
                "name": clean(r.get("ImageFileName")),
                "cmdline": args,
                "image_path": image_path_from_cmdline(args),
                "create_time": clean(r.get("CreateTime")),
                "eprocess_addr": eprocess,
                "source_ref": "windows.pslist",
            }
        )
    return rows


def map_connections(netscan: list[dict]) -> list[dict]:
    return [
        {
            "owner_pid": to_int(r.get("PID")),
            "protocol": clean(r.get("Proto")),
            "local_addr": clean(r.get("LocalAddr")),
            "local_port": to_int(r.get("LocalPort")),
            "remote_addr": clean(r.get("ForeignAddr")),
            "remote_port": to_int(r.get("ForeignPort")),
            "state": clean(r.get("State")),
            "source_ref": f"windows.netscan@{to_int(r.get('Offset'))}",
        }
        for r in netscan
        if to_int(r.get("PID")) is not None
    ]


def map_handles(handles: list[dict], *, types: tuple[str, ...] = ("Process",)) -> list[dict]:
    rows = []
    for r in handles:
        htype = clean(r.get("Type"))
        if htype not in types or to_int(r.get("PID")) is None:
            continue
        name = clean(r.get("Name"))
        m = _PID_IN_NAME.search(name or "") if htype == "Process" else None
        rows.append(
            {
                "owner_pid": to_int(r.get("PID")),
                "handle_type": htype,
                "target_name": name,
                "target_pid": int(m.group(1)) if m else None,
                "granted_access": to_int(r.get("GrantedAccess")),
                "source_ref": f"windows.handles@{to_int(r.get('Offset'))}",
            }
        )
    return rows


def map_regions(vadinfo: list[dict], *, executable_only: bool = True) -> list[dict]:
    rows = []
    for r in vadinfo:
        prot = clean(r.get("Protection"))
        start, end = to_int(r.get("Start VPN")), to_int(r.get("End VPN"))
        if to_int(r.get("PID")) is None or start is None or end is None:
            continue
        if executable_only and "EXECUTE" not in (prot or ""):
            continue
        rows.append(
            {
                "owner_pid": to_int(r.get("PID")),
                "start_addr": start * PAGE,
                "end_addr": (end + 1) * PAGE - 1,
                "protection": prot,
                "is_private": bool(to_int(r.get("PrivateMemory"))),
                "mapped_file": clean(r.get("File")),
                "source_ref": f"windows.vadinfo@{to_int(r.get('Offset'))}",
            }
        )
    return rows


def map_scan_hits(vadyarascan: list[dict]) -> list[dict]:
    return [
        {
            "owner_pid": to_int(r.get("PID")),
            "rule": clean(r.get("Rule")),
            "offset": to_int(r.get("Offset")) or 0,
            "source_ref": "windows.vadyarascan",
        }
        for r in vadyarascan
        if to_int(r.get("PID")) is not None and clean(r.get("Rule"))
    ]


def map_malfind(malfind: list[dict]) -> list[dict]:
    """Malfind flags injected code (VADs with suspicious protection/disassembly). Column names
    vary across outputs; tolerate missing fields (UNVERIFIED on real images, Phase 0)."""
    rows = []
    for r in malfind:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        start = to_int(r.get("Start VPN") or r.get("Start") or r.get("VadStart"))
        end = to_int(r.get("End VPN") or r.get("End") or r.get("VadEnd"))
        prot = clean(r.get("Protection"))
        note_parts = [str(v) for k, v in r.items() if k in ("Notes", "Disasm", "Hexdump") and v]
        rows.append(
            {
                "owner_pid": pid,
                "start_vpn": start,
                "end_vpn": end,
                "protection": prot,
                "tag": clean(r.get("Tag")),
                "commit_charge": to_int(r.get("CommitCharge")),
                "private_memory": bool(to_int(r.get("PrivateMemory")))
                if to_int(r.get("PrivateMemory")) is not None
                else None,
                "note": " | ".join(note_parts)[:500] if note_parts else None,
                "source_ref": "windows.malfind",
            }
        )
    return rows


def map_hollowprocesses(rows_in: list[dict]) -> list[dict]:
    """Hollowing indicators (UNVERIFIED column names on real images)."""
    out = []
    for r in rows_in:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        notes = clean(r.get("Notes")) or clean(r.get("Note")) or clean(r.get("Reasons"))
        out.append(
            {
                "owner_pid": pid,
                "process_name": clean(r.get("Process")) or clean(r.get("ImageFileName")),
                "note": str(notes)[:500] if notes else "hollowing indicator reported",
                "source_ref": "windows.hollowprocesses",
            }
        )
    return out


def map_suspicious_threads(rows_in: list[dict]) -> list[dict]:
    """Threads with suspicious start addresses (windows.suspicious_threads, Vol3 2.28.2).

    Columns (plugin source): Process, PID, TID, Context, Address, VAD Path, Note.
    """
    out = []
    for r in rows_in:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        note = clean(_first(r, "Note", "Notes", "Context"))
        out.append(
            {
                "owner_pid": pid,
                "tid": to_int(_first(r, "TID", "Tid")),
                "start_address": to_int(_first(r, "Address", "StartAddress", "Win32StartAddress")),
                "start_path": clean(_first(r, "VAD Path", "StartPath", "Module", "Path")),
                "protection": clean(r.get("Protection")),
                "note": str(note)[:500] if note else None,
                "source_ref": "windows.suspicious_threads",
            }
        )
    return out


def _yn(v: Any) -> bool | None:
    if v in _EMPTY:
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return None


_VIEWS = ("pslist", "psscan", "csrss", "thrdscan")


def _merge_flag(values: list[bool | None]) -> bool | None:
    """True if any row says visible; False if rows only say hidden; None if nothing was reported."""
    if any(v is True for v in values):
        return True
    if any(v is False for v in values):
        return False
    return None


def map_psxview(rows_in: list[dict]) -> list[dict]:
    """Cross-view process visibility: ONE row per (PID, name) with the views OR-merged.

    Verified on a real image (Phase 0 review, Vol3 2.28.2): psxview returns TWO complementary
    rows for every process, e.g. (pslist=True, psscan=False) + (pslist=False, psscan=True). The
    likely cause is that one row is keyed by the virtual and the other by the physical offset
    (not confirmed). Judging rows one at a time flags EVERY process as 'hidden'. A process is
    visible in a view if ANY of its rows says so. Deciding what is suspicious is the signal's job.
    Columns used: PID, Name, csrss, pslist, psscan, thrdscan.
    """
    groups: dict[tuple[int, str | None], list[dict]] = {}
    for r in rows_in:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        name = clean(r.get("Name") or r.get("Process"))
        groups.setdefault((pid, name), []).append(r)
    out = []
    for (pid, name), rows in groups.items():
        flags = {v: _merge_flag([_yn(r.get(v)) for r in rows]) for v in _VIEWS}
        out.append(
            {
                "owner_pid": pid,
                "process_name": name,
                **flags,
                "note": f"views merged from {len(rows)} psxview row(s)",
                "source_ref": "windows.psxview",
            }
        )
    return out


def map_processghosting(rows_in: list[dict]) -> list[dict]:
    """Process ghosting indicators (UNVERIFIED column names)."""
    out = []
    for r in rows_in:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        note = clean(r.get("Note") or r.get("FILE_OBJECT") or r.get("Path")) or "ghosting indicator"
        out.append(
            {
                "owner_pid": pid,
                "process_name": clean(r.get("Process") or r.get("ImageFileName") or r.get("Name")),
                "note": str(note)[:500],
                "source_ref": "windows.processghosting",
            }
        )
    return out


def map_registry_keys(printkey: list[dict]) -> list[dict]:
    """Registry values from windows.registry.printkey.

    Columns (plugin source): Last Write Time, Hive Offset, Type, Key, Name, Data, Volatile.
    printkey reads hives, so rows carry NO PID: they are owned by the System process (pid 4)
    like every other kernel-resident artifact. Rows without a value name are key/subkey
    listings and are skipped.
    """
    rows = []
    for r in printkey:
        key_path = clean(_first(r, "Key", "KeyPath"))
        value_name = clean(_first(r, "Name", "ValueName"))
        if not key_path or value_name is None:
            continue
        if clean(r.get("Type")) in ("Key", "Subkey", None):
            continue
        value_data = clean(_first(r, "Data", "ValueData"))
        kp = str(key_path).lower()
        key_type = "Unknown"
        if "\\run\\" in kp + "\\" or "\\runonce\\" in kp + "\\" or kp.endswith("\\run"):
            key_type = "Run"
        elif "\\winlogon" in kp:
            key_type = "Winlogon"
        elif "\\appinit_dlls" in kp or str(value_name).lower() == "appinit_dlls":
            key_type = "AppInit_DLLs"
        elif "\\image file execution options" in kp:
            key_type = "Image File Execution Options"
        rows.append(
            {
                "owner_pid": 4,
                "key_path": key_path,
                "value_name": value_name,
                "value_data": None if value_data is None else str(value_data),
                "key_type": key_type,
                "source_ref": f"windows.registry.printkey@{to_int(r.get('Hive Offset'))}",
            }
        )
    return rows


def map_scheduled_tasks(scheduled_tasks: list[dict]) -> list[dict]:
    """Scheduled tasks from windows.registry.scheduled_tasks (hive data, no PID -> System).

    Columns (plugin source): Task Name, Principal ID, Display Name, Enabled, Creation Time,
    Last Run Time, Last Successful Run Time, Trigger Type, Trigger Description, Action Type,
    Action, Action Arguments, Action Context, Working Directory, Key Name.
    """
    rows = []
    for r in scheduled_tasks:
        task_name = clean(_first(r, "Task Name", "TaskName", "Display Name"))
        if not task_name:
            continue
        action = clean(_first(r, "Action", "Command", "Actions"))
        args = clean(r.get("Action Arguments"))
        command = " ".join(str(x) for x in (action, args) if x) or None
        rows.append(
            {
                "owner_pid": 4,
                "task_name": task_name,
                "task_path": clean(_first(r, "Working Directory", "Key Name", "TaskPath")),
                "command": command,
                "author": clean(_first(r, "Principal ID", "Author", "UserId")),
                "enabled": _yn(_first(r, "Enabled", "Status")),
                "source_ref": f"windows.registry.scheduled_tasks@{clean(r.get('Key Name'))}",
            }
        )
    return rows


def map_services(svcscan: list[dict]) -> list[dict]:
    """Windows services from windows.svcscan.SvcScan.

    UNVERIFIED on a real image (same status as the other mappings here). Columns (plugin source):
    Offset, Order, PID, Start, State, Type, Name, Display, Binary, Binary (Registry), Dll.
    A service with no running PID is attributed to System (pid 4), like other registry-derived rows.
    """
    rows = []
    for r in svcscan:
        name = clean(_first(r, "Name", "ServiceName"))
        if not name:
            continue
        pid = to_int(_first(r, "PID", "Pid"))
        rows.append(
            {
                "owner_pid": pid if pid and pid > 0 else 4,
                "service_name": str(name),
                "display_name": clean(_first(r, "Display", "DisplayName")),
                "binary_path": clean(_first(r, "Binary", "Binary (Registry)", "ImagePath")),
                "service_dll": clean(_first(r, "Dll", "ServiceDll")),
                "start_type": clean(_first(r, "Start", "StartType")),
                "state": clean(_first(r, "State")),
                "service_type": clean(_first(r, "Type", "ServiceType")),
                "source_ref": f"windows.svcscan@{to_int(r.get('Offset'))}:{name}",
            }
        )
    return rows


def map_loaded_modules(dlllist: list[dict]) -> list[dict]:
    """Per-process DLLs from windows.dlllist.DllList.

    UNVERIFIED on a real image. Columns (plugin source): PID, Process, Base, Size, Name, Path,
    LoadTime, LoadCount, File output. Rows without a PID are dropped (no owner to attribute to).
    """
    rows = []
    for r in dlllist:
        pid = to_int(_first(r, "PID", "Pid"))
        name = clean(_first(r, "Name", "BaseDllName"))
        if pid is None or not name:
            continue
        base = to_int(_first(r, "Base", "DllBase"))
        rows.append(
            {
                "owner_pid": pid,
                "module_name": str(name),
                "path": clean(_first(r, "Path", "FullDllName")),
                "base_addr": base,
                "size": to_int(_first(r, "Size", "SizeOfImage")),
                "load_time": _safe_time(_first(r, "LoadTime", "Load Time")),
                "source_ref": f"windows.dlllist@{pid}:{base}",
            }
        )
    return rows


def map_kernel_drivers(driverscan: list[dict]) -> list[dict]:
    """Kernel drivers from windows.driverscan.

    Columns (plugin source): Offset, Start, Size, Service Key, Driver Name, Name.
    """
    rows = []
    for r in driverscan:
        driver_name = clean(_first(r, "Driver Name", "Name", "DriverName"))
        start = to_int(_first(r, "Start", "Base"))
        size = to_int(r.get("Size"))
        end = (start + size) if start and size else None
        rows.append(
            {
                "owner_pid": 4,  # drivers belong to the System process
                "driver_name": driver_name,
                "driver_path": clean(_first(r, "Path", "ImagePath")),
                "start_addr": start,
                "end_addr": end,
                "service_name": clean(_first(r, "Service Key", "Service")),
                "service_type": clean(r.get("Type")),
                "start_type": clean(r.get("StartType")),
                "irp_handlers": None,  # filled by driverirp
                "source_ref": f"windows.driverscan@{to_int(r.get('Offset'))}",
            }
        )
    return rows


def map_driver_irp(driverirp: list[dict]) -> dict:
    """IRP handlers from driverirp plugin - returns dict keyed by driver name."""
    irp_map = {}
    for r in driverirp:
        driver_name = clean(r.get("DriverName") or r.get("Driver"))
        if not driver_name:
            continue
        irp_name = clean(r.get("IrpName") or r.get("MajorFunction"))
        irp_addr = to_int(r.get("IrpAddress") or r.get("Address"))
        if irp_name and irp_addr:
            irp_map.setdefault(driver_name, []).append(f"{irp_name}:0x{irp_addr:x}")
    return irp_map


def map_drivermodule(drivermodule: list[dict]) -> list[dict]:
    """Drivers from windows.drivermodule (drivers matched against loaded modules).

    Columns (plugin source): Offset, Known Exception, Driver Name, Service Key, Alternative Name.
    """
    rows = []
    for r in drivermodule:
        name = clean(_first(r, "Driver Name", "Alternative Name", "ModuleName", "Name"))
        if not name:
            continue
        rows.append(
            {
                "owner_pid": 4,
                "driver_name": name,
                "driver_path": clean(_first(r, "Path", "ImagePath")),
                "start_addr": None,
                "end_addr": None,
                "service_name": clean(_first(r, "Service Key", "Service")),
                "service_type": None,
                "start_type": None,
                "irp_handlers": None,
                "source_ref": f"windows.drivermodule@{to_int(r.get('Offset'))}",
            }
        )
    return rows


_KERNEL_SSDT_OWNERS = frozenset(
    {
        "ntoskrnl.exe",
        "ntkrnlpa.exe",
        "ntkrnlmp.exe",
        "ntkrpamp.exe",
        "win32k.sys",
        "win32kbase.sys",
        "win32kfull.sys",
    }
)


def map_ssdt(ssdt: list[dict]) -> list[dict]:
    """SSDT entries from windows.ssdt. Columns (plugin source): Index, Address, Module, Symbol.

    The plugin lists EVERY entry. An entry is a hook candidate only when its target lies outside
    the kernel/win32k images (the standard SSDT-hook criterion; Volatility command reference:
    entries pointing outside ntoskrnl.exe/win32k.sys are suspicious). Marking every entry as
    hooked (previous behaviour) produced one false hit per service.
    """
    rows = []
    for r in ssdt:
        index = to_int(r.get("Index"))
        if index is None:
            continue
        module = clean(_first(r, "Module", "ModuleName"))
        rows.append(
            {
                "owner_pid": 4,  # SSDT is kernel-global
                "hook_index": index,
                "function_name": clean(_first(r, "Symbol", "Function", "Name")),
                "hook_addr": to_int(_first(r, "Address", "HookAddress")),
                "module_name": module,
                "is_hooked": module is None or str(module).lower() not in _KERNEL_SSDT_OWNERS,
                "source_ref": f"windows.ssdt#{index}",
            }
        )
    return rows


def map_callbacks(callbacks: list[dict]) -> list[dict]:
    """Kernel callbacks from windows.callbacks.

    Columns (plugin source): Type, Callback, Module, Symbol, Detail.
    """
    rows = []
    for r in callbacks:
        callback_type = clean(_first(r, "Type", "CallbackType"))
        callback_addr = to_int(_first(r, "Callback", "Address", "CallbackAddress"))
        if not callback_type or callback_addr is None:
            continue
        rows.append(
            {
                "owner_pid": 4,  # callbacks are kernel-global
                "callback_type": callback_type,
                "callback_addr": callback_addr,
                "module_name": clean(_first(r, "Module", "ModuleName")),
                "callback_func": clean(_first(r, "Symbol", "Detail", "Function")),
                "source_ref": f"windows.callbacks@0x{callback_addr:x}",
            }
        )
    return rows


def map_modules(modules: list[dict], *, is_unloaded: bool = False) -> list[dict]:
    """Kernel modules from windows.modules / modscan / unloadedmodules.

    modules: Offset, Base, Size, Name, Path, File output.
    unloadedmodules: Name, StartAddress, EndAddress, Time.
    """
    rows = []
    for r in modules:
        base = to_int(_first(r, "Base", "StartAddress", "BaseAddress", "Start"))
        size = to_int(_first(r, "Size", "ImageSize"))
        end = to_int(r.get("EndAddress"))
        if size is None and base is not None and end is not None and end >= base:
            size = end - base
        rows.append(
            {
                "owner_pid": 4,
                "module_name": clean(_first(r, "Name", "ModuleName", "BaseDllName")),
                "base_addr": base,
                "size": size,
                "path": clean(_first(r, "Path", "FullDllName", "ImagePath")),
                "is_unloaded": is_unloaded,
                "timestamp": _safe_time(_first(r, "Time", "Timestamp")),
                "source_ref": f"windows.{'unloaded' if is_unloaded else ''}modules"
                f"@{to_int(r.get('Offset'))}",
            }
        )
    return rows


def _duration_ms(value: Any) -> int | None:
    """'H:MM:SS[.ffffff]' or a plain number -> milliseconds."""
    v = clean(value)
    if v is None:
        return None
    if isinstance(v, int | float):
        return int(v)
    m = re.fullmatch(r"(?:(\d+) days?, )?(\d+):(\d+):(\d+)(?:\.(\d+))?", str(v).strip())
    if not m:
        return to_int(v)
    days, h, mi, s, frac = m.groups()
    ms = ((int(days or 0) * 24 + int(h)) * 60 + int(mi)) * 60 + int(s)
    return ms * 1000 + (int((frac or "0").ljust(3, "0")[:3]))


def map_userassist(userassist: list[dict]) -> list[dict]:
    """UserAssist values from windows.registry.userassist (hive data, no PID -> System).

    Columns (plugin source): Hive Offset, Hive Name, Path, Last Write Time, Type, Name, ID,
    Count, Focus Count, Time Focused, Last Updated, Raw Data. Key/Subkey rows (structure) and
    unreadable rows are skipped; only decoded program entries are kept.
    """
    rows = []
    for r in userassist:
        name = clean(_first(r, "Name", "AppName", "ValueName"))
        if not name or clean(r.get("Type")) in ("Key", "Subkey", None):
            continue
        rows.append(
            {
                "owner_pid": 4,
                "sid": None,  # the plugin exposes the hive name, not the SID
                "app_name": str(name),
                "run_count": to_int(_first(r, "Count", "RunCount")),
                "focus_count": to_int(_first(r, "Focus Count", "FocusCount")),
                "focus_time_ms": _duration_ms(_first(r, "Time Focused", "FocusTimeMs")),
                "last_run_time": _safe_time(_first(r, "Last Updated", "LastRunTime", "LastRun")),
                "source_ref": f"windows.registry.userassist@{to_int(r.get('Hive Offset'))}",
            }
        )
    return rows


def map_shimcache(shimcache: list[dict]) -> list[dict]:
    """AppCompat/ShimCache entries from windows.shimcachemem (Vol3 2.28.2).

    Columns (plugin source): Order, Last Modified, Last Update, Exec Flag, File Size, File Path.
    Verified against the plugin source: the previous mapper read non-existent columns
    (Path/LastModified/Executed) and therefore produced rows with no path.
    """
    rows = []
    for r in shimcache:
        path = clean(_first(r, "File Path", "Path", "FilePath"))
        if not path:
            continue
        rows.append(
            {
                "owner_pid": 4,  # system-wide
                "path": str(path),
                "last_modified": _safe_time(
                    _first(r, "Last Modified", "LastModified", "Timestamp")
                ),
                "executed": _yn(_first(r, "Exec Flag", "Executed", "HasExecuted")),
                "source_ref": f"windows.shimcachemem#{to_int(r.get('Order'))}",
            }
        )
    return rows


def map_envars(envars: list[dict]) -> list[dict]:
    """Environment variables from envars plugin."""
    rows = []
    for r in envars:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        var_name = clean(r.get("Variable") or r.get("Name") or r.get("Key"))
        var_value = clean(r.get("Value") or r.get("Data"))
        rows.append(
            {
                "owner_pid": pid,
                "var_name": var_name,
                "var_value": var_value,
                "source_ref": f"windows.envars@{to_int(r.get('Offset'))}",
            }
        )
    return rows


def map_privileges(privileges: list[dict]) -> list[dict]:
    """Token privileges from windows.privileges.Privs.

    Columns (plugin source): PID, Process, Value, Privilege, Attributes, Description.
    `Attributes` is TEXT such as "Present,Enabled,Default" (not an integer): the previous
    mapper parsed it as an int and left attributes/is_enabled NULL on every row of a real image
    (measured: 1890/1890 NULL), which made the token_impersonation signal unable to fire.
    """
    rows = []
    for r in privileges:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        attr_text = clean(r.get("Attributes"))
        flags = (
            {f.strip().lower() for f in str(attr_text).split(",") if f.strip()}
            if attr_text is not None
            else None
        )
        bits = None
        if flags is not None:
            # SE_PRIVILEGE_ENABLED_BY_DEFAULT=0x1, SE_PRIVILEGE_ENABLED=0x2 (winnt.h)
            bits = (0x1 if "default" in flags else 0) | (0x2 if "enabled" in flags else 0)
        rows.append(
            {
                "owner_pid": pid,
                "privilege_name": clean(_first(r, "Privilege", "Name")),
                "attributes": bits,
                "is_enabled": None if flags is None else ("enabled" in flags),
                "source_ref": f"windows.privileges#{pid}:{to_int(r.get('Value'))}",
            }
        )
    return rows


def map_timers(timers: list[dict]) -> list[dict]:
    """Kernel timers from windows.timers.

    Columns (plugin source): Offset, DueTime, Period(ms), Signaled, Routine, Module, Symbol.
    """
    rows = []
    for r in timers:
        due_raw = clean(r.get("DueTime"))
        rows.append(
            {
                "owner_pid": 4,  # timers are kernel-global
                "timer_type": clean(_first(r, "Signaled", "Type", "TimerType")),
                "due_time": to_int(due_raw) if due_raw is not None else None,
                "period": to_int(_first(r, "Period(ms)", "Period")),
                "dpc_routine": to_int(_first(r, "Routine", "DpcRoutine", "Dpc")),
                "module_name": clean(_first(r, "Module", "ModuleName")),
                "source_ref": f"windows.timers@{to_int(r.get('Offset'))}",
            }
        )
    return rows


def map_consoles(consoles: list[dict]) -> list[dict]:
    """Console history from windows.consoles.Consoles.

    Columns (plugin source): Offset, PID, Process, Title, HistoryBufferSize,
    NumberOfHistoryBuffers, HistoryBufferMax, CommandHistorySize, CommandBufferSize,
    OutputBuffer, CommandLine, etc.
    """
    rows = []
    for r in consoles:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        # Console output is often in a buffer; extract command lines
        # Multiple possible fields for command content
        command = clean(_first(r, "CommandLine", "Command", "OutputBuffer", "Title"))
        # Timestamp may not be directly available; use a placeholder
        rows.append(
            {
                "owner_pid": pid,
                "console_pid": pid,
                "command": command,
                "timestamp": None,  # consoles plugin doesn't provide timestamps
                "source_ref": f"windows.consoles#{pid}@{to_int(r.get('Offset'))}",
            }
        )
    return rows


def map_cmdscan(cmdscan: list[dict]) -> list[dict]:
    """Command history from windows.cmdline.CmdScan.

    Columns (plugin source): Offset, PID, Process, CommandLine, Timestamp.
    """
    rows = []
    for r in cmdscan:
        pid = to_int(r.get("PID"))
        if pid is None:
            continue
        command = clean(r.get("CommandLine"))
        # CmdScan may provide timestamp
        ts_raw = r.get("Timestamp")
        timestamp = None
        if ts_raw is not None:
            try:
                from datetime import datetime, timezone
                # Try parsing various timestamp formats
                ts_str = str(ts_raw).replace("Z", "+00:00")
                timestamp = datetime.fromisoformat(ts_str)
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
            except Exception:
                pass
        rows.append(
            {
                "owner_pid": pid,
                "console_pid": pid,
                "command": command,
                "timestamp": timestamp,
                "source_ref": f"windows.cmdscan#{pid}@{to_int(r.get('Offset'))}",
            }
        )
    return rows
