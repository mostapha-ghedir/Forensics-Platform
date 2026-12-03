"""Run an extractor in an isolated child process.

The child writes immutable Parquet artifacts only; the parent (control process) registers them in
the DuckDB catalog. A crash, hang or hostile evidence can therefore not take the control process
down. We always use the `spawn` start method (the only one that behaves the same on Windows).

Stderr from the child is captured and returned to the parent for diagnostics and retry logic.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyarrow as pa

from dfp.core.case.evidence import EvidenceRecord
from dfp.core.plugins.contracts import ExtractionRequest, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.plugins.registry import load_extractor
from dfp.core.schema import SCHEMA_VERSION
from dfp.core.store.artifacts import ArtifactExistsError, ArtifactKey, ArtifactStore, params_hash


class ExtractorFailed(Exception):
    """An extractor ran and failed. `transient` says whether a retry can help."""

    transient = False  # the extractor reported its own error: re-running gives the same result


class ExtractorTimeout(ExtractorFailed):
    transient = True


class ExtractorCrashed(ExtractorFailed):
    transient = True


@dataclass(frozen=True)
class ProducedArtifact:
    key: ArtifactKey
    path: Path
    rows: int


def _apply_memory_limit(limit_mb: int | None) -> None:
    if not limit_mb:
        return
    try:  # POSIX
        import resource

        limit = limit_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ImportError, ValueError, OSError):
        pass


def _apply_windows_job_limit(pid: int, limit_mb: int | None) -> None:
    """Best-effort per-process memory cap on Windows via a Job Object (ctypes, stdlib only).

    The job handle is closed after assignment: without JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE the
    running process keeps the limit. Optional by nature of the platform; failures are ignored so
    extraction still runs (a limit that cannot be applied is safer than breaking analysis).
    """
    if not limit_mb or os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.POINTER(ctypes.c_ulong)),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    JobObjectExtendedLimitInformation = 9
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return
    try:
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.ProcessMemoryLimit = limit_mb * 1024 * 1024
        if not kernel32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
        ):
            return
        access = PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
        proc_handle = kernel32.OpenProcess(access, False, pid)
        if not proc_handle:
            return
        try:
            kernel32.AssignProcessToJobObject(job, proc_handle)
        finally:
            kernel32.CloseHandle(proc_handle)
    finally:
        kernel32.CloseHandle(job)


def _dump_tables(tables: dict[str, pa.Table]) -> bytes:
    # Pack as: [name_len, name, table_len, table_ipc] repeated.
    import struct

    out = bytearray()
    for name, table in tables.items():
        nb = name.encode("utf-8")
        buf = pa.BufferOutputStream()
        with pa.ipc.new_stream(buf, table.schema) as writer:
            writer.write_table(table)
        tb = buf.getvalue().to_pybytes()
        out += struct.pack("<I", len(nb)) + nb + struct.pack("<I", len(tb)) + tb
    return bytes(out)


def _load_tables(blob: bytes) -> dict[str, pa.Table]:
    import struct

    tables: dict[str, pa.Table] = {}
    i = 0
    while i < len(blob):
        (nlen,) = struct.unpack_from("<I", blob, i)
        i += 4
        name = blob[i : i + nlen].decode("utf-8")
        i += nlen
        (tlen,) = struct.unpack_from("<I", blob, i)
        i += 4
        reader = pa.ipc.open_stream(pa.py_buffer(blob[i : i + tlen]))
        tables[name] = reader.read_all()
        i += tlen
    return tables


def _child(
    conn: Any,
    manifest_json: str,
    evidence_json: str,
    params: dict[str, Any],
    store_root: str,
    out_dir: str,
    run_id: str,
    memory_limit_mb: int | None,
    artifacts_blob: bytes,
) -> None:
    # Clean MSYS2/Cygwin environment variables that cause buffer/crash issues on Windows
    if os.name == "nt":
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
        for v in bad_vars:
            os.environ.pop(v, None)
        path = os.environ.get("PATH", "")
        if "/usr/bin" in path or "/mingw64/bin" in path:
            parts = [p for p in path.split(os.pathsep) if not ("/usr/" in p or "/mingw" in p)]
            os.environ["PATH"] = os.pathsep.join(parts)
        os.environ.setdefault("MSYS_NO_PATHCONV", "1")
        os.environ.setdefault("MSYS2_ARG_CONV_EXCL", "*")

    # Capture stderr in child process
    import io

    stderr_capture = io.StringIO()
    old_stderr = sys.stderr
    sys.stderr = stderr_capture

    try:
        _apply_memory_limit(memory_limit_mb)
        manifest = PluginManifest.model_validate_json(manifest_json)
        evidence = EvidenceRecord.model_validate_json(evidence_json)
        store = ArtifactStore(Path(store_root))
        extractor = load_extractor(manifest)
        request = ExtractionRequest(
            evidence=evidence,
            params=params,
            out_dir=Path(out_dir),
            run_id=run_id,
            artifacts=_load_tables(artifacts_blob),
        )
        produced = []
        for result in extractor.run(request):
            key = ArtifactKey(
                evidence_key=evidence.cache_key,
                artifact_type=result.artifact_type,
                extractor_id=manifest.id,
                extractor_version=manifest.version,
                params_hash=params_hash(params),
                schema_version=SCHEMA_VERSION,
            )
            try:
                path = store.write(key, result.table)
            except ArtifactExistsError:
                path = store.path(key)
            produced.append((key.__dict__, str(path), result.table.num_rows))
        stderr_output = stderr_capture.getvalue()
        conn.send(("ok", produced, stderr_output))
    except ExtractorSkipped as exc:
        conn.send(("skipped", str(exc), stderr_capture.getvalue()))
    except BaseException as exc:  # noqa: BLE001 - report anything to the parent
        stderr_output = stderr_capture.getvalue()
        error_msg = f"{type(exc).__name__}: {exc}"
        if stderr_output.strip():
            error_msg += f"\n--- stderr ---\n{stderr_output}"
        conn.send(("error", error_msg))
    finally:
        sys.stderr = old_stderr
        conn.close()


def run_extractor(
    manifest: PluginManifest,
    evidence: EvidenceRecord,
    params: dict[str, Any],
    *,
    store_root: Path,
    out_dir: Path,
    run_id: str,
    timeout: float = 300,
    memory_limit_mb: int | None = None,
    artifacts: dict[str, pa.Table] | None = None,
) -> tuple[list[ProducedArtifact], str]:
    """Run extractor and return (produced_artifacts, stderr_output).

    Returns stderr even on success for diagnostics.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = mp.get_context("spawn")
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(
        target=_child,
        args=(
            child_conn,
            manifest.model_dump_json(),
            evidence.model_dump_json(),
            params,
            str(store_root),
            str(out_dir),
            run_id,
            memory_limit_mb,
            _dump_tables(artifacts or {}),
        ),
        daemon=True,
    )
    proc.start()
    _apply_windows_job_limit(proc.pid or 0, memory_limit_mb)
    child_conn.close()
    try:
        if not parent_conn.poll(timeout):
            raise ExtractorTimeout(f"{manifest.id} exceeded {timeout}s")
        try:
            received = parent_conn.recv()
            # Handle both old (2-tuple) and new (3-tuple) protocol for test compatibility
            if len(received) == 3:
                status, payload, stderr_output = received
            else:
                status, payload = received
                stderr_output = ""
        except EOFError as exc:
            proc.join(2)
            raise ExtractorCrashed(
                f"{manifest.id} died unexpectedly (exit code {proc.exitcode})"
            ) from exc
    finally:
        parent_conn.close()
        proc.join(2)
        if proc.is_alive():
            proc.kill()
            proc.join()
    if status == "skipped":
        raise ExtractorSkipped(f"{manifest.id}: {payload}")
    if status != "ok":
        raise ExtractorFailed(f"{manifest.id}: {payload}")
    return [
        ProducedArtifact(ArtifactKey(**k), Path(path), rows) for k, path, rows in payload
    ], stderr_output
