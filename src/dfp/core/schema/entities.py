"""Canonical artifact schemas (Arrow). Every artifact row carries provenance columns."""

from __future__ import annotations

import hashlib
from collections.abc import Callable

import pyarrow as pa

# Every row must say where it came from, so any finding can be traced back to the evidence.
PROVENANCE_COLUMNS = (
    "evidence_key",
    "extractor_id",
    "extractor_version",
    "run_id",
    "source_ref",  # address/offset inside the evidence (e.g. EPROCESS virtual address)
)


def _prov() -> list[pa.Field]:
    return [
        pa.field("evidence_key", pa.string(), nullable=False),
        pa.field("extractor_id", pa.string(), nullable=False),
        pa.field("extractor_version", pa.string(), nullable=False),
        pa.field("run_id", pa.string(), nullable=False),
        pa.field("source_ref", pa.string()),
    ]


def process_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("pid", pa.int64(), nullable=False),
            pa.field("ppid", pa.int64()),
            pa.field("name", pa.string()),
            pa.field("image_path", pa.string()),
            pa.field("cmdline", pa.string()),
            pa.field("create_time", pa.timestamp("us", tz="UTC")),
            pa.field("eprocess_addr", pa.uint64()),
            *_prov(),
        ]
    )


def connection_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("protocol", pa.string()),
            pa.field("local_addr", pa.string()),
            pa.field("local_port", pa.int64()),
            pa.field("remote_addr", pa.string()),
            pa.field("remote_port", pa.int64()),
            pa.field("state", pa.string()),
            *_prov(),
        ]
    )


def handle_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("handle_type", pa.string()),
            pa.field("target_name", pa.string()),
            pa.field("target_pid", pa.int64()),
            pa.field("granted_access", pa.int64()),
            *_prov(),
        ]
    )


def memory_region_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("start_addr", pa.uint64()),
            pa.field("end_addr", pa.uint64()),
            pa.field("protection", pa.string()),
            pa.field("is_private", pa.bool_()),
            pa.field("mapped_file", pa.string()),
            *_prov(),
        ]
    )


def scan_hit_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("rule", pa.string()),
            pa.field("offset", pa.uint64()),
            *_prov(),
        ]
    )


def malfind_hit_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("start_vpn", pa.uint64()),
            pa.field("end_vpn", pa.uint64()),
            pa.field("protection", pa.string()),
            pa.field("tag", pa.string()),
            pa.field("commit_charge", pa.int64()),
            pa.field("private_memory", pa.bool_()),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def hollow_process_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("process_name", pa.string()),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def suspicious_thread_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("tid", pa.int64()),
            pa.field("start_address", pa.uint64()),
            pa.field("start_path", pa.string()),
            pa.field("protection", pa.string()),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def process_visibility_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("process_name", pa.string()),
            pa.field("pslist", pa.bool_()),
            pa.field("psscan", pa.bool_()),
            pa.field("csrss", pa.bool_()),
            pa.field("thrdscan", pa.bool_()),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def ghost_process_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("process_name", pa.string()),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def registry_key_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("key_path", pa.string()),
            pa.field("value_name", pa.string()),
            pa.field("value_data", pa.string()),
            pa.field("key_type", pa.string()),  # Run, RunOnce, Winlogon, etc.
            *_prov(),
        ]
    )


def scheduled_task_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("task_name", pa.string()),
            pa.field("task_path", pa.string()),
            pa.field("command", pa.string()),
            pa.field("author", pa.string()),
            pa.field("enabled", pa.bool_()),
            *_prov(),
        ]
    )


def service_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("service_name", pa.string()),
            pa.field("display_name", pa.string()),
            pa.field("binary_path", pa.string()),
            pa.field("service_dll", pa.string()),
            pa.field("start_type", pa.string()),
            pa.field("state", pa.string()),
            pa.field("service_type", pa.string()),
            *_prov(),
        ]
    )


def loaded_module_schema() -> pa.Schema:
    """A DLL mapped into one process (windows.dlllist). Not the kernel module list."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("module_name", pa.string()),
            pa.field("path", pa.string()),
            pa.field("base_addr", pa.uint64()),
            pa.field("size", pa.int64()),
            pa.field("load_time", pa.timestamp("us", tz="UTC")),
            *_prov(),
        ]
    )


def kernel_driver_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("driver_name", pa.string()),
            pa.field("driver_path", pa.string()),
            pa.field("start_addr", pa.uint64()),
            pa.field("end_addr", pa.uint64()),
            pa.field("service_name", pa.string()),
            pa.field("service_type", pa.string()),
            pa.field("start_type", pa.string()),
            pa.field("irp_handlers", pa.string()),  # JSON list of IRP handler names
            *_prov(),
        ]
    )


def ssdt_hook_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("hook_index", pa.int64()),
            pa.field("function_name", pa.string()),
            pa.field("hook_addr", pa.uint64()),
            pa.field("module_name", pa.string()),
            pa.field("is_hooked", pa.bool_()),
            *_prov(),
        ]
    )


def system_callback_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("callback_type", pa.string()),  # PsSetCreateProcessNotifyRoutine, etc.
            pa.field("callback_addr", pa.uint64()),
            pa.field("module_name", pa.string()),
            pa.field("callback_func", pa.string()),
            *_prov(),
        ]
    )


def kernel_module_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("module_name", pa.string()),
            pa.field("base_addr", pa.uint64()),
            pa.field("size", pa.uint64()),
            pa.field("path", pa.string()),
            pa.field("is_unloaded", pa.bool_()),
            pa.field("timestamp", pa.timestamp("us", tz="UTC")),
            *_prov(),
        ]
    )


def userassist_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("sid", pa.string()),
            pa.field("app_name", pa.string()),
            pa.field("run_count", pa.int64()),
            pa.field("focus_count", pa.int64()),
            pa.field("focus_time_ms", pa.int64()),
            pa.field("last_run_time", pa.timestamp("us", tz="UTC")),
            *_prov(),
        ]
    )


def shimcache_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("path", pa.string()),
            pa.field("last_modified", pa.timestamp("us", tz="UTC")),
            pa.field("executed", pa.bool_()),
            *_prov(),
        ]
    )


def envars_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("var_name", pa.string()),
            pa.field("var_value", pa.string()),
            *_prov(),
        ]
    )


def process_privileges_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("privilege_name", pa.string()),
            pa.field("attributes", pa.int64()),  # enabled, enabled_by_default, etc.
            pa.field("is_enabled", pa.bool_()),
            *_prov(),
        ]
    )


def kernel_timer_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("timer_type", pa.string()),  # periodic, one-shot, DPC
            pa.field("due_time", pa.int64()),  # relative/absolute
            pa.field("period", pa.int64()),
            pa.field("dpc_routine", pa.uint64()),
            pa.field("module_name", pa.string()),
            *_prov(),
        ]
    )


def console_history_schema() -> pa.Schema:
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("owner_entity_id", pa.string()),
            pa.field("owner_pid", pa.int64()),
            pa.field("console_pid", pa.int64()),
            pa.field("command", pa.string()),
            pa.field("timestamp", pa.timestamp("us", tz="UTC")),
            *_prov(),
        ]
    )


ARTIFACT_SCHEMAS: dict[str, Callable[[], pa.Schema]] = {
    "process": process_schema,
    "connection": connection_schema,
    "handle": handle_schema,
    "memory_region": memory_region_schema,
    "scan_hit": scan_hit_schema,
    "malfind_hit": malfind_hit_schema,
    "hollow_process": hollow_process_schema,
    "suspicious_thread": suspicious_thread_schema,
    "process_visibility": process_visibility_schema,
    "ghost_process": ghost_process_schema,
    "registry_key": registry_key_schema,
    "scheduled_task": scheduled_task_schema,
    "service": service_schema,
    "loaded_module": loaded_module_schema,
    "kernel_driver": kernel_driver_schema,
    "ssdt_hook": ssdt_hook_schema,
    "system_callback": system_callback_schema,
    "kernel_module": kernel_module_schema,
    "userassist": userassist_schema,
    "shimcache": shimcache_schema,
    "envars": envars_schema,
    "process_privileges": process_privileges_schema,
    "kernel_timer": kernel_timer_schema,
    "console_history": console_history_schema,
}


def process_entity_id(
    evidence_key: str, eprocess_addr: int | None, pid: int, create_time_iso: str | None
) -> str:
    """Stable identity for a process: never PID alone (PIDs are reused)."""
    raw = f"{evidence_key}|{eprocess_addr}|{pid}|{create_time_iso or ''}"
    return "proc:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def row_entity_id(prefix: str, *parts: object) -> str:
    raw = "|".join(str(p) for p in parts)
    return f"{prefix}:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
