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


def disk_partition_schema() -> pa.Schema:
    """One partition table entry (MBR/GPT) in a disk image."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("slot", pa.int64()),
            pa.field("type_code", pa.string()),
            pa.field("description", pa.string()),
            pa.field("start_byte", pa.int64()),
            pa.field("length_bytes", pa.int64()),
            pa.field("is_allocated", pa.bool_()),
            *_prov(),
        ]
    )


def disk_volume_schema() -> pa.Schema:
    """A filesystem inside a partition (one volume per openable filesystem)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("partition_slot", pa.int64()),
            pa.field("fs_type", pa.string()),
            pa.field("volume_label", pa.string()),
            pa.field("block_size", pa.int64()),
            pa.field("block_count", pa.int64()),
            pa.field("offset_byte", pa.int64()),  # filesystem start, absolute in image
            *_prov(),
        ]
    )


def file_record_schema() -> pa.Schema:
    """A file or directory entry from a filesystem listing, including deleted
    entries. FAT/TSK fills mtime/crtime/atime; the NTFS MFT extractor also
    fills the si_*/fn_* pairs (SI = $STANDARD_INFORMATION, FN = $FILE_NAME) so
    timestomping (SI vs FN mismatch) is detectable."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("path", pa.string()),
            pa.field("name", pa.string()),
            pa.field("extension", pa.string()),
            pa.field("size", pa.int64()),
            pa.field("is_dir", pa.bool_()),
            pa.field("is_deleted", pa.bool_()),
            pa.field("meta_addr", pa.int64()),
            pa.field("volume_offset", pa.int64()),
            pa.field("ads_name", pa.string()),  # NTFS alternate data stream name
            pa.field("snapshot_id", pa.string()),  # shadow copy GUID for historical (VSS) rows
            pa.field("mtime", pa.timestamp("us", tz="UTC")),
            pa.field("crtime", pa.timestamp("us", tz="UTC")),
            pa.field("atime", pa.timestamp("us", tz="UTC")),
            pa.field("si_crtime", pa.timestamp("us", tz="UTC")),
            pa.field("si_mtime", pa.timestamp("us", tz="UTC")),
            pa.field("fn_crtime", pa.timestamp("us", tz="UTC")),
            pa.field("fn_mtime", pa.timestamp("us", tz="UTC")),
            *_prov(),
        ]
    )


def registry_value_schema() -> pa.Schema:
    """One registry value read from a hive extracted from the image (disk side:
    independent of the memory pack's live-registry registry_key artifact)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("hive", pa.string()),
            pa.field("key_path", pa.string()),
            pa.field("value_name", pa.string()),
            pa.field("value_type", pa.string()),
            pa.field("value_data", pa.string()),
            pa.field("last_write", pa.timestamp("us", tz="UTC")),
            pa.field("snapshot_id", pa.string()),  # shadow copy GUID (historical rows)
            *_prov(),
        ]
    )


def event_record_schema() -> pa.Schema:
    """One Windows event log (EVTX) record."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("channel", pa.string()),
            pa.field("provider", pa.string()),
            pa.field("record_id", pa.int64()),
            pa.field("event_id", pa.int64()),
            pa.field("time", pa.timestamp("us", tz="UTC")),
            pa.field("computer", pa.string()),
            pa.field("level", pa.int64()),
            pa.field("detail", pa.string()),  # JSON: task, process_id, thread_id
            pa.field("snapshot_id", pa.string()),  # shadow copy GUID (historical rows)
            *_prov(),
        ]
    )


def carve_hit_schema() -> pa.Schema:
    """A file recovered from unallocated space by signature carving, or resident
    data recovered from an unallocated MFT record."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("file_type", pa.string()),
            pa.field("offset", pa.int64()),  # absolute byte offset in the image
            pa.field("size", pa.int64()),
            pa.field("sha256", pa.string()),
            pa.field("content_path", pa.string()),  # extracted file, relative to run
            pa.field("source_region", pa.string()),  # unallocated | volume_slack | mft_resident
            pa.field("validated", pa.bool_()),  # structure-validated (end marker found)
            # complete | partial | metadata_only | fragment
            pa.field("recovery_status", pa.string()),
            *_prov(),
        ]
    )


def string_hit_schema() -> pa.Schema:
    """An ASCII/UTF-16 string found in the image, with its absolute offset."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("text", pa.string()),
            pa.field("offset", pa.int64()),
            pa.field("encoding", pa.string()),
            *_prov(),
        ]
    )


def file_data_hash_schema() -> pa.Schema:
    """SHA-256 of file content read from the image plus its known-file status
    (NSRL-style hash set membership: known_clean / known_bad / unknown).

    Hash completeness is explicit (ADR-0038): a row must say WHAT was hashed —
    a complete-file hash (hash_complete=true) or a partial-content hash
    (hash_complete=false, with bytes_hashed < file_size and the truncation
    reason). A partial hash MUST never be compared against a complete-file
    hash set (its kff_status stays 'unverifiable_partial', never known_*)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("path", pa.string()),
            pa.field("sha256", pa.string()),
            pa.field("size", pa.int64()),  # bytes actually hashed
            # known_clean | known_bad | unknown | unverifiable_partial
            pa.field("kff_status", pa.string()),
            pa.field("hash_set", pa.string()),  # which set decided (e.g. custom, NSRL)
            pa.field("hash_algorithm", pa.string()),  # e.g. sha256
            pa.field("bytes_hashed", pa.int64()),  # bytes covered by the hash
            pa.field("file_size", pa.int64()),  # true file size where known
            pa.field("hash_complete", pa.bool_()),  # hash covers the whole file
            pa.field("truncation_reason", pa.string()),  # why partial: max_bytes | read_error
            *_prov(),
        ]
    )


def bitlocker_state_schema() -> pa.Schema:
    """BitLocker (FVE) detection per volume: encrypted volumes are skipped by
    the filesystem extractors; the FVEK can later come from a paired memory
    image (fusion) or be recovered from the FVE metadata clear key."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("partition_slot", pa.int64()),
            pa.field("encrypted", pa.bool_()),
            pa.field("signature", pa.string()),
            pa.field("protector", pa.string()),  # detected | clear_key | supplied_fvek
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def usn_record_schema() -> pa.Schema:
    """One NTFS USN journal record ($UsnJrnl:$J): the change journal is the
    primary deletion forensics source (create/delete/rename with times)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("mft_ref", pa.int64()),  # file reference (record number part)
            pa.field("parent_mft_ref", pa.int64()),
            pa.field("usn", pa.int64()),  # sequence number inside the journal
            pa.field("timestamp", pa.timestamp("us", tz="UTC")),
            pa.field("reason", pa.string()),  # hex flags, e.g. 0x00002000
            # decoded flags, e.g. 'FILE_CREATE|FILE_DELETE' (readable in reports)
            pa.field("reason_names", pa.string()),
            pa.field("file_attributes", pa.string()),  # decoded attributes
            pa.field("name", pa.string()),  # file name at journal time
            pa.field("volume_offset", pa.int64()),
            *_prov(),
        ]
    )


def prefetch_entry_schema() -> pa.Schema:
    """One Windows prefetch file (SCCA): evidence that an executable RAN, with
    run count and last run times — execution evidence the filesystem lacks."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("filename", pa.string()),  # executable name, e.g. VSSADMIN.EXE
            pa.field("source_path", pa.string()),  # path of the .pf file in the image
            pa.field("version", pa.int64()),  # SCCA format version (23, 26, 30)
            pa.field("run_count", pa.int64()),
            pa.field("last_run_time", pa.timestamp("us", tz="UTC")),
            pa.field("volume_serial", pa.string()),  # hex volume the runs came from
            pa.field("run_times", pa.string()),  # JSON: v26/30 last-8 run times
            pa.field("referenced_files", pa.string()),  # JSON: files touched at launch
            pa.field("compressed", pa.bool_()),  # MAM (LZXPRESS Huffman) file
            *_prov(),
        ]
    )


def recycle_item_schema() -> pa.Schema:
    """One Recycle Bin $I record: what was deleted, when, from where, how big."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("original_path", pa.string()),
            pa.field("file_size", pa.int64()),
            pa.field("deleted_time", pa.timestamp("us", tz="UTC")),
            pa.field("version", pa.int64()),  # $I format version (1 = Vista, 2 = Win10)
            pa.field("source_path", pa.string()),  # path of the $I file in the image
            *_prov(),
        ]
    )


def task_entry_schema() -> pa.Schema:
    """One scheduled task parsed from its Task Scheduler XML definition."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("name", pa.string()),  # task URI path
            pa.field("source_path", pa.string()),  # path of the XML file in the image
            pa.field("action_type", pa.string()),  # exec | powershell | comhandler
            pa.field("command", pa.string()),
            pa.field("arguments", pa.string()),
            pa.field("author", pa.string()),
            pa.field("run_level", pa.string()),  # LeastPrivilege | HighestAvailable
            *_prov(),
        ]
    )


def lnk_entry_schema() -> pa.Schema:
    """One Windows shortcut (LNK): user activity evidence — the target path and
    its times survive deletion of the target file itself (Recent/Desktop/Start
    Menu and anywhere else on disk)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # path of the .lnk in the image
            pa.field("target_path", pa.string()),  # resolved local/network target
            pa.field("arguments", pa.string()),
            pa.field("working_dir", pa.string()),
            pa.field("description", pa.string()),  # HasName string
            pa.field("icon_location", pa.string()),
            pa.field("target_size", pa.int64()),
            pa.field("target_crtime", pa.timestamp("us", tz="UTC")),
            pa.field("target_mtime", pa.timestamp("us", tz="UTC")),
            pa.field("target_atime", pa.timestamp("us", tz="UTC")),
            pa.field("machine_id", pa.string()),  # tracker data block, e.g. win-test
            *_prov(),
        ]
    )


def jumplist_entry_schema() -> pa.Schema:
    """One jump-list destination: a DestList entry or an embedded LNK stream
    from *.automaticDestinations-ms / *.customDestinations-ms (per-app usage
    history in AppData\\...\\Recent)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # path of the -ms file
            pa.field("app_id", pa.string()),  # file name stem = application id
            pa.field("entry_kind", pa.string()),  # destlist | lnk_stream
            pa.field("category", pa.string()),  # customDestinations category
            pa.field("target_path", pa.string()),  # DestList path / LNK target
            pa.field("hostname", pa.string()),
            pa.field("entry_number", pa.int64()),
            pa.field("pinned", pa.bool_()),
            pa.field("last_modified", pa.timestamp("us", tz="UTC")),
            *_prov(),
        ]
    )


def srum_entry_schema() -> pa.Schema:
    """One SRUM (System Resource Usage Monitor) row: either an ESE table
    inventory row (table_name set, usage columns null) or a decoded usage row
    from the AppResourceUseInfo / NetworkDataUsage / EnergyUsage tables
    (app_id + measurements set). Usage rows are decoded from the ESE b-tree
    itself (ADR-0039); column meanings follow the published SRUM schemas."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # e.g. \Windows\System32\sru\SRUDB.dat
            pa.field("table_name", pa.string()),  # e.g. {D10CA2FE-...} AppResourceUseInfo
            pa.field("page_size", pa.int64()),
            pa.field("page_count", pa.int64()),
            pa.field("format_revision", pa.int64()),
            pa.field("note", pa.string()),
            # decoded usage row (inventory rows leave these null)
            pa.field("app_id", pa.string()),  # application id (exe path / package id)
            pa.field("user_sid", pa.string()),  # owning user SID
            pa.field("time", pa.timestamp("us", tz="UTC")),  # bucket start time
            pa.field("app_duration_ms", pa.int64()),  # AppResourceUseInfo
            pa.field("foreground_cycles", pa.int64()),
            pa.field("background_cycles", pa.int64()),
            pa.field("face_layer_cycles", pa.int64()),
            pa.field("bytes_sent", pa.int64()),  # NetworkDataUsage
            pa.field("bytes_received", pa.int64()),
            pa.field("energy_use", pa.int64()),  # EnergyUsage (mWh)
            pa.field("bytes_read", pa.int64()),  # DiskUsage
            pa.field("bytes_written", pa.int64()),
            pa.field("row_sequence", pa.int64()),  # catalog row identifier
            *_prov(),
        ]
    )


def service_entry_schema() -> pa.Schema:
    """One Windows service from the disk's SYSTEM hive (Services\\<name>
    subkeys): name, image path, start type. Persistence + execution evidence
    independent of the event log (7045 only records NEW installs)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("hive", pa.string()),  # e.g. SYSTEM
            pa.field("key_path", pa.string()),  # e.g. \System\CurrentControlSet\Services\x
            pa.field("name", pa.string()),  # service (key) name
            pa.field("display_name", pa.string()),
            pa.field("image_path", pa.string()),  # ImagePath value, e.g. C:\\x\\svc.exe -k
            pa.field("start_type", pa.int64()),  # raw Start value
            pa.field("start_type_name", pa.string()),  # boot | system | demand | disabled
            pa.field("service_type", pa.string()),  # own_process | kernel_driver | ...
            pa.field("snapshot_id", pa.string()),  # shadow copy GUID (historical rows)
            pa.field("description", pa.string()),
            pa.field("last_write", pa.timestamp("us", tz="UTC")),
            *_prov(),
        ]
    )


def bam_entry_schema() -> pa.Schema:
    """One Background Activity Moderator (BAM) entry from the SYSTEM hive
    (Services\\bam\\State\\UserSettings\\<SID>): the executable path is the
    VALUE NAME and the data blob's first 8 bytes are the last-run FILETIME —
    per-user execution evidence that survives deletion of the binary."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("sid", pa.string()),  # owning user SID
            pa.field("path", pa.string()),  # executable path (value name)
            pa.field("snapshot_id", pa.string()),  # shadow copy GUID (historical rows)
            pa.field("last_run_time", pa.timestamp("us", tz="UTC")),
            pa.field("hive", pa.string()),  # e.g. SYSTEM
            pa.field("key_path", pa.string()),
            *_prov(),
        ]
    )


def vss_snapshot_schema() -> pa.Schema:
    """One volume shadow copy, enumerated from the VSS catalog at
    volume+0x1e00 (per the libvshadow VSS format spec), with copy-on-write
    divergence between the snapshot store and the live volume blocks."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("partition_slot", pa.int64()),
            pa.field("volume_offset", pa.int64()),
            pa.field("shadow_copy_id", pa.string()),  # GUID
            pa.field("store_id", pa.string()),  # GUID (used in the store filename)
            pa.field("creation_time", pa.timestamp("us", tz="UTC")),
            pa.field("machine", pa.string()),  # store information: machine string
            pa.field("snapshot_context", pa.string()),  # hex, e.g. 0x1d
            pa.field("attribute_flags", pa.string()),  # hex VSS_VOLSNAP_ATTR_*
            pa.field("block_count", pa.int64()),  # store block descriptors seen
            pa.field("divergent_blocks", pa.int64()),  # differing live vs snapshot
            pa.field("diverged_detail", pa.string()),
            pa.field("historical_files", pa.int64()),  # files listed through the view
            pa.field("missing_from_live", pa.int64()),  # in snapshot, gone live
            pa.field("missing_detail", pa.string()),  # JSON sample of removed paths
            *_prov(),
        ]
    )


def timeline_event_schema() -> pa.Schema:
    """One unified timeline event, derived from every timestamped disk artifact
    (file_record SI/FN times, event_record, usn_record, prefetch, recycle,
    lnk/jumplist targets, vss snapshots)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("time", pa.timestamp("us", tz="UTC")),
            pa.field("source", pa.string()),  # e.g. 'event_record', 'usn_record'
            pa.field("event_kind", pa.string()),  # e.g. 'file_deleted', 'logon_failure'
            pa.field("summary", pa.string()),  # one-line human description
            # entity_id of the originating artifact row (provenance stays traceable)
            pa.field("ref_entity_id", pa.string()),
            pa.field("detail", pa.string()),  # JSON extra context
            *_prov(),
        ]
    )


def amcache_entry_schema() -> pa.Schema:
    """One Amcache.hve application-file entry, decoded from the hive
    (Win10: Root\\InventoryApplicationFile; Win8: Root\\File\\<vol>\\<set>\\
    0x?????? REG_BINARY entries). Amcache records application INSTALLATION and
    FILE EXISTENCE with SHA-1 hashes — not execution evidence by itself."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("entry_format", pa.string()),  # win8 | win10_inventory
            pa.field("source_path", pa.string()),  # path of Amcache.hve in the image
            pa.field("path", pa.string()),  # full file path from the entry
            pa.field("file_name", pa.string()),
            pa.field("sha1", pa.string()),  # Amcache stores SHA-1 (not SHA-256)
            pa.field("file_size", pa.int64()),
            pa.field("link_time", pa.timestamp("us", tz="UTC")),  # install/write evidence
            pa.field("compile_time", pa.timestamp("us", tz="UTC")),
            pa.field("product_name", pa.string()),
            pa.field("file_description", pa.string()),
            pa.field("publisher", pa.string()),
            pa.field("program_id", pa.string()),
            pa.field("volume_id", pa.string()),  # win8: volume serial the set belongs to
            pa.field("key_path", pa.string()),  # provenance inside the hive
            pa.field("last_write", pa.timestamp("us", tz="UTC")),
            pa.field("note", pa.string()),
            pa.field("snapshot_id", pa.string()),  # shadow copy GUID (historical rows)
            *_prov(),
        ]
    )


def shellbag_entry_schema() -> pa.Schema:
    """One ShellBags entry, decoded in-repo from the UsrClass.dat bagMRU
    binary (ShellItem structures): proof that a user OPENED or navigated to a
    folder — including deleted folders, removable media and network paths the
    filesystem no longer lists."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # path of the hive in the image
            pa.field("slot_path", pa.string()),  # reconstructed bag path (folder chain)
            pa.field("item_type", pa.string()),  # volume | folder | network | uri | unknown
            pa.field("item_name", pa.string()),
            pa.field("extension", pa.string()),
            pa.field("mod_time", pa.timestamp("us", tz="UTC")),  # folder modification time
            pa.field("create_time", pa.timestamp("us", tz="UTC")),  # some formats carry it
            pa.field("file_size", pa.int64()),
            pa.field("internal_key", pa.string()),  # MRU bag key (provenance)
            pa.field("note", pa.string()),
            pa.field("snapshot_id", pa.string()),  # shadow copy GUID (historical rows)
            *_prov(),
        ]
    )


def browser_history_schema() -> pa.Schema:
    """One browser history/download/visit row from Chromium (Chrome, Edge)
    or Firefox (places.sqlite) profile databases, including WAL-recovered
    rows where the -wal file survives."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("browser", pa.string()),  # chrome | edge | firefox | chromium
            pa.field("profile", pa.string()),  # profile name (Default, Profile 1, ...)
            pa.field("source_path", pa.string()),  # database file path in the image
            pa.field("entry_kind", pa.string()),  # visit | url | download | search
            pa.field("url", pa.string()),
            pa.field("title", pa.string()),
            pa.field("visit_time", pa.timestamp("us", tz="UTC")),
            pa.field("last_visit_time", pa.timestamp("us", tz="UTC")),
            pa.field("download_path", pa.string()),
            pa.field("target_path", pa.string()),
            pa.field("received_bytes", pa.int64()),
            pa.field("total_bytes", pa.int64()),
            pa.field("danger_type", pa.int64()),  # Chromium download danger level
            pa.field("from_visit_url", pa.string()),
            pa.field("visit_count", pa.int64()),
            pa.field("search_term", pa.string()),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def ntfs_security_schema() -> pa.Schema:
    """One $Secure $SDS entry: the volume-wide security-id <-> security
    descriptor relationship (NTFS stores descriptors once per unique SD and
    references them by security id from every record's $STANDARD_INFORMATION)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("security_id", pa.int64()),
            pa.field("sds_hash", pa.string()),  # hash the catalog uses (hex)
            pa.field("descriptor_size", pa.int64()),
            pa.field("owner_sid", pa.string()),  # parsed owner SID
            pa.field("group_sid", pa.string()),
            pa.field("control_flags", pa.string()),  # hex SE_CONTROL flags
            pa.field("volume_offset", pa.int64()),
            *_prov(),
        ]
    )


def ntfs_log_record_schema() -> pa.Schema:
    """One NTFS $LogFile transaction record (RCRM restart area / RCRD client
    entries), structure-parsed per the $LogFile page/record layout. Client
    entries carry the filesystem metadata operation (create/delete/rename/...
    via the redo/undo op codes); timestamped operations become timeline
    evidence independent of $MFT and the USN journal."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("lsn", pa.int64()),  # log sequence number
            pa.field("record_type", pa.string()),  # rcrd_client | rcrm_restart | page_header
            pa.field("page_number", pa.int64()),
            pa.field("client_id", pa.int64()),  # client index (usn/mft bit for MFT clients)
            pa.field("transaction_id", pa.int64()),
            pa.field("redo_op", pa.string()),  # named redo operation
            pa.field("undo_op", pa.string()),  # named undo operation
            pa.field("mft_ref", pa.int64()),  # target record, where present
            pa.field("mft_parent_ref", pa.int64()),
            pa.field("name", pa.string()),  # file name, where recoverable
            pa.field("timestamp", pa.timestamp("us", tz="UTC")),  # operation time, where present
            pa.field("data_len", pa.int64()),  # redo/undo payload size present
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def command_history_schema() -> pa.Schema:
    """One PowerShell command from PSReadLine history (ConsoleHost_history.txt)
    or a PowerShell transcript (Windows PowerShell\\transcripts\\*.txt). History
    rows have no per-command time (the file mtime bounds them); transcripts
    carry the invocation timestamp in the log line."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # path of the history/transcript file
            pa.field("kind", pa.string()),  # psreadline | transcript
            pa.field("host", pa.string()),  # transcript: hostname line
            pa.field("username", pa.string()),  # transcript: user context line
            pa.field("command", pa.string()),
            pa.field("command_time", pa.timestamp("us", tz="UTC")),  # transcripts only
            pa.field("sequence", pa.int64()),  # command position in the file
            pa.field("note", pa.string()),  # e.g. history: bounded by file mtime
            *_prov(),
        ]
    )


def wer_report_schema() -> pa.Schema:
    """One Windows Error Reporting row: a parsed .wer report file
    (ReportArchive/ReportQueue) or a module row decoded from a WER minidump.
    Crashed/hung application evidence — WER records the app path and event
    time even when the binary itself is gone; minidump module lists prove
    which DLLs were loaded in the crashing process."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # path of the .wer/.dmp file
            pa.field("kind", pa.string()),  # wer_file | minidump | kernel_dump
            pa.field("report_id", pa.string()),  # WER report folder identifier
            pa.field("event_type", pa.string()),  # crash | hang | report | module
            pa.field("app_name", pa.string()),
            pa.field("app_path", pa.string()),  # full path of the faulting application
            pa.field("event_time", pa.timestamp("us", tz="UTC")),
            pa.field("module_path", pa.string()),  # minidump module rows: loaded DLL
            pa.field("module_size", pa.int64()),
            pa.field("module_timestamp", pa.timestamp("us", tz="UTC")),  # PE link time
            pa.field("detail", pa.string()),  # JSON: sig, friendly name, files, ...
            *_prov(),
        ]
    )


def bits_job_schema() -> pa.Schema:
    """One Background Intelligent Transfer Service (BITS) job decoded from the
    ESE database qmgr.db: remote URL, local staging path, owner SID and
    transfer sizes. BITS is abused to download payloads and stage exfiltration
    archives (T1197); the database survives when the job itself is cancelled."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # qmgr.db path in the image
            pa.field("job_id", pa.string()),  # job GUID
            pa.field("owner_sid", pa.string()),
            pa.field("display_name", pa.string()),
            pa.field("remote_url", pa.string()),
            pa.field("local_path", pa.string()),  # local staged file path
            pa.field("bytes_total", pa.int64()),
            pa.field("bytes_transferred", pa.int64()),
            pa.field("created_time", pa.timestamp("us", tz="UTC")),
            pa.field("modified_time", pa.timestamp("us", tz="UTC")),
            pa.field("state", pa.string()),  # e.g. queued | transferred | cancelled
            pa.field("note", pa.string()),  # unmapped columns preserved (JSON)
            *_prov(),
        ]
    )


def search_entry_schema() -> pa.Schema:
    """One Windows Search (Windows.edb) entry: a crawled URL/file path with
    its work id. The search index records files that Windows indexed —
    including files later deleted — making it deletion evidence; its
    SystemIndex tables are ESE tables read by the in-repo ESE engine."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # Windows.edb path in the image
            pa.field("table_name", pa.string()),  # ESE table the row came from
            pa.field("url", pa.string()),  # crawled URL (file:///C:/...)
            pa.field("path", pa.string()),  # decoded filesystem path
            pa.field("work_id", pa.int64()),  # search-engine work identifier
            pa.field("crawl_time", pa.timestamp("us", tz="UTC")),
            pa.field("note", pa.string()),  # unmapped columns preserved (JSON)
            *_prov(),
        ]
    )


def device_mount_schema() -> pa.Schema:
    """One removable-device or mounted-volume sighting: USBSTOR device
    instances, MountedDevices volume letters, UsrClass MountPoints2 drive
    letters and network share mounts, plus setupapi.dev.log install events.
    first_seen/last_seen bound the device's presence on the machine — the
    basis for removable-media and data-staging investigations."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source", pa.string()),  # usbstor | mounteddevices | mountpoints2 | setupapi
            pa.field("kind", pa.string()),  # usb_storage | volume | netshare | ...
            pa.field("device_id", pa.string()),  # hardware id string
            pa.field("serial", pa.string()),  # USB serial (instance suffix)
            pa.field("friendly_name", pa.string()),  # e.g. 'USB Mass Storage Device'
            pa.field("mount_point", pa.string()),  # drive letter / share the device was seen at
            pa.field("first_seen", pa.timestamp("us", tz="UTC")),
            pa.field("last_seen", pa.timestamp("us", tz="UTC")),
            pa.field("user_sid", pa.string()),  # mountpoints2 rows: owning user hive
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def mru_entry_schema() -> pa.Schema:
    """One typed most-recently-used entry: RecentDocs, RunMRU, TypedPaths,
    WordWheelQuery, ComDlg32 LastVisited/OpenSave MRUs and Office MRUs,
    decoded from per-value binaries with ordinals. User activity evidence:
    documents opened, commands typed, paths typed into Explorer — many of
    these survive the deletion of the referenced file."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # hive path in the image
            pa.field("kind", pa.string()),  # recentdocs | runmru | typedpaths | wordwheel | ...
            pa.field("ordinal", pa.int64()),  # MRUListEx position (0 = most recent)
            pa.field("path", pa.string()),  # decoded entry path
            pa.field("extension", pa.string()),
            pa.field("entry_time", pa.timestamp("us", tz="UTC")),  # where the binary carries one
            pa.field("note", pa.string()),  # decoding provenance / partial decodes
            *_prov(),
        ]
    )


def wmi_subscription_schema() -> pa.Schema:
    """One WMI event subscription recovered from the CIM repository
    (wbem\\Repository\\OBJECTS.DATA): __EventFilter + __FilterToConsumerBinding
    + CommandLineEventConsumer/ActiveScriptEventConsumer. WMI persistence
    (T1546.003) executes attacker commands on system events; rows are
    reconstructed from repository strings with the method stated in note."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # OBJECTS.DATA path in the image
            pa.field("namespace", pa.string()),  # e.g. root\\subscription
            pa.field("filter_name", pa.string()),
            pa.field("filter_query", pa.string()),  # e.g. SELECT * FROM __InstanceModificationEvent
            pa.field("consumer_name", pa.string()),
            pa.field("consumer_kind", pa.string()),  # commandline | activescript | other
            pa.field("command", pa.string()),
            pa.field("script", pa.string()),  # ActiveScriptEventConsumer ScriptText
            *_prov(),
        ]
    )


def sam_account_schema() -> pa.Schema:
    """One SAM account: name, RID, type, flags and the timestamps decoded from
    the user's F value (last logon, password set, last failed logon, failure
    count). Account-creation and hidden-account evidence independent of the
    event log (4720 may be cleared while the SAM row survives)."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),  # SAM hive path in the image
            pa.field("rid", pa.int64()),  # relative identifier
            pa.field("name", pa.string()),
            pa.field("sid", pa.string()),  # machine SID + RID
            pa.field("account_type", pa.string()),  # user | machine | group | alias
            pa.field("comment", pa.string()),
            pa.field("is_disabled", pa.bool_()),
            pa.field("is_hidden", pa.bool_()),  # name ends with $ (net session trick)
            pa.field("last_login", pa.timestamp("us", tz="UTC")),  # from the F value
            pa.field("password_last_set", pa.timestamp("us", tz="UTC")),
            pa.field("last_failed_login", pa.timestamp("us", tz="UTC")),
            pa.field("failed_count", pa.int64()),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def sync_trace_schema() -> pa.Schema:
    """One cloud-synchronization client sighting (OneDrive, Google Drive,
    Dropbox, Box): installation evidence, sync root folders, account hints and
    last-activity bounds from log/config metadata. No credentials, tokens or
    file contents are extracted — only presence, scope and timing evidence."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("client", pa.string()),  # onedrive | gdrive | dropbox | box
            pa.field("evidence_path", pa.string()),  # install dir / config file
            pa.field("sync_root", pa.string()),  # folder the client synchronizes
            pa.field("account_hint", pa.string()),  # e.g. email in config metadata
            pa.field("last_activity", pa.timestamp("us", tz="UTC")),
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def reparse_point_schema() -> pa.Schema:
    """One NTFS reparse point ($REPARSE_POINT attribute): junctions, symbolic
    links and mount points with their substitute (target) names. Used for
    persistence and hiding (symlink tricks), and honest volume topology
    mapping for path resolution during recovery."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("volume_offset", pa.int64()),
            pa.field("mft_ref", pa.int64()),
            pa.field("path", pa.string()),  # owning file path
            pa.field("tag", pa.string()),  # hex reparse tag
            pa.field("tag_name", pa.string()),  # MOUNT_POINT | SYMLINK | ...
            pa.field("target_path", pa.string()),  # decoded substitute name
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def ntfs_object_id_schema() -> pa.Schema:
    """One $OBJECT_ID / $Extend\\$ObjId record: the GUID the file got at
    creation plus birth identifiers (the volume it was born on and the
    original file reference). Object ids let the same file be tracked across
    renames and moves — a strong correlation identity beyond path or name."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("volume_offset", pa.int64()),
            pa.field("mft_ref", pa.int64()),
            pa.field("object_id", pa.string()),  # GUID assigned at creation
            pa.field("birth_volume_id", pa.string()),  # GUID of the originating volume
            pa.field("birth_object_id", pa.string()),  # original object id
            pa.field("birth_file_id", pa.string()),  # original file reference (hex)
            pa.field("note", pa.string()),
            *_prov(),
        ]
    )


def fw_event_schema() -> pa.Schema:
    """One line from the Windows firewall log (pfirewall.log /
    firewall.log): allow/drop decisions with direction, addresses, ports and
    the owning program. Often the only network evidence on a disk-only case:
    dropped outbound bursts = beaconing / exfiltration attempts."""
    return pa.schema(
        [
            pa.field("entity_id", pa.string(), nullable=False),
            pa.field("source_path", pa.string()),
            pa.field("time", pa.timestamp("us", tz="UTC")),
            pa.field("action", pa.string()),  # ALLOW | DROP
            pa.field("direction", pa.string()),  # IN | OUT
            pa.field("protocol", pa.string()),  # TCP | UDP | ICMP
            pa.field("local_ip", pa.string()),
            pa.field("local_port", pa.int64()),
            pa.field("remote_ip", pa.string()),
            pa.field("remote_port", pa.int64()),
            pa.field("program_path", pa.string()),
            pa.field("note", pa.string()),  # size/icmp fields preserved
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
    # disk pack (schema v0.7.0, ADR-0031)
    "disk_partition": disk_partition_schema,
    "disk_volume": disk_volume_schema,
    "file_record": file_record_schema,
    "registry_value": registry_value_schema,
    "event_record": event_record_schema,
    "carve_hit": carve_hit_schema,
    "string_hit": string_hit_schema,
    "file_data_hash": file_data_hash_schema,
    "bitlocker_state": bitlocker_state_schema,
    # disk pack (schema v0.8.0, ADR-0034)
    "usn_record": usn_record_schema,
    "prefetch_entry": prefetch_entry_schema,
    "recycle_item": recycle_item_schema,
    "task_entry": task_entry_schema,
    "timeline_event": timeline_event_schema,
    # disk pack (schema v0.9.0, ADR-0035)
    "lnk_entry": lnk_entry_schema,
    "jumplist_entry": jumplist_entry_schema,
    "srum_entry": srum_entry_schema,
    "vss_snapshot": vss_snapshot_schema,
    # disk pack (schema v0.10.0, ADR-0036)
    "service_entry": service_entry_schema,
    "bam_entry": bam_entry_schema,
    # disk pack (schema v0.11.0, ADR-0038)
    "amcache_entry": amcache_entry_schema,
    "shellbag_entry": shellbag_entry_schema,
    "browser_history": browser_history_schema,
    "ntfs_log_record": ntfs_log_record_schema,
    "ntfs_security": ntfs_security_schema,
    # disk pack (schema v0.12.0, ADR-0043) — strictly additive: 12 new disk
    # artifact types, no memory-pack type changed (all rows keep the same
    # provenance columns; see ADR-0043 for the cache invalidation note)
    "command_history": command_history_schema,
    "wer_report": wer_report_schema,
    "bits_job": bits_job_schema,
    "search_entry": search_entry_schema,
    "device_mount": device_mount_schema,
    "mru_entry": mru_entry_schema,
    "wmi_subscription": wmi_subscription_schema,
    "sam_account": sam_account_schema,
    "sync_trace": sync_trace_schema,
    "reparse_point": reparse_point_schema,
    "ntfs_object_id": ntfs_object_id_schema,
    "fw_event": fw_event_schema,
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
