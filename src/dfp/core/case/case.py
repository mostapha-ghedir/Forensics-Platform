"""A Case is a local folder holding everything derived from evidence. Evidence is never copied."""

from __future__ import annotations

import json
import os
import platform
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from dfp import __version__
from dfp.core.case.custody import CustodyLog, utc_now_iso
from dfp.core.case.evidence import (
    EvidenceChanged,
    EvidenceKind,
    EvidenceRecord,
    check_unchanged,
    full_sha256,
    quick_fingerprint,
)
from dfp.core.schema.version import CASE_FORMAT_VERSION, SCHEMA_VERSION


class CaseError(Exception):
    pass


def _atomic_write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


class Case:
    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self.custody = CustodyLog(self.root / "custody.log")
        self._lock = threading.RLock()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="dfp-hash")
        self._pending: list[Future[None]] = []

    # ---- layout -------------------------------------------------------------------------
    @property
    def meta_path(self) -> Path:
        return self.root / "case.json"

    @property
    def evidence_path(self) -> Path:
        return self.root / "evidence.json"

    @property
    def artifacts_dir(self) -> Path:
        return self.root / "artifacts"

    @property
    def reports_dir(self) -> Path:
        return self.root / "reports"

    @property
    def catalog_path(self) -> Path:
        return self.root / "analysis.duckdb"

    # ---- lifecycle ----------------------------------------------------------------------
    @classmethod
    def init(cls, root: Path | str, name: str, *, actor: str | None = None) -> Case:
        root = Path(root)
        if root.exists() and any(root.iterdir()):
            raise CaseError(f"case folder is not empty: {root}")
        root.mkdir(parents=True, exist_ok=True)
        case = cls(root)
        case.artifacts_dir.mkdir()
        case.reports_dir.mkdir()
        meta = {
            "name": name,
            "format_version": CASE_FORMAT_VERSION,
            "schema_version": SCHEMA_VERSION,
            "created_at": utc_now_iso(),
        }
        _atomic_write_json(case.meta_path, meta)
        _atomic_write_json(case.evidence_path, {"evidence": []})
        case.custody.append(
            "case_created",
            actor=actor,
            name=name,
            format_version=CASE_FORMAT_VERSION,
            schema_version=SCHEMA_VERSION,
            dfp_version=__version__,
            python=platform.python_version(),
        )
        return case

    @classmethod
    def open(cls, root: Path | str) -> Case:
        root = Path(root)
        meta_path = root / "case.json"
        if not meta_path.exists():
            raise CaseError(f"not a case folder (no case.json): {root}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("format_version") != CASE_FORMAT_VERSION:
            raise CaseError(f"unsupported case format: {meta.get('format_version')}")
        case = cls(root)
        case.custody.verify()
        return case

    def meta(self) -> dict[str, Any]:
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def close(self) -> None:
        self._executor.shutdown(wait=True)

    # ---- evidence -----------------------------------------------------------------------
    def list_evidence(self) -> list[EvidenceRecord]:
        with self._lock:
            data = json.loads(self.evidence_path.read_text(encoding="utf-8"))
        return [EvidenceRecord.model_validate(e) for e in data["evidence"]]

    def _save_evidence(self, records: list[EvidenceRecord]) -> None:
        _atomic_write_json(
            self.evidence_path, {"evidence": [r.model_dump(mode="json") for r in records]}
        )

    def get_evidence(self, key: str) -> EvidenceRecord:
        """Look up by cache key, fingerprint, or evidence id (full or prefix >= 8 chars)."""
        for r in self.list_evidence():
            candidates = {r.cache_key, r.fingerprint, r.evidence_id}
            if r.sha256:
                candidates.add(r.sha256)
            if key in candidates or (len(key) >= 8 and any(c.startswith(key) for c in candidates)):
                return r
        raise CaseError(f"unknown evidence: {key}")

    def register_evidence(
        self,
        path: Path | str,
        kind: EvidenceKind,
        *,
        host_id: str | None = None,
        actor: str | None = None,
        background: bool = True,
    ) -> EvidenceRecord:
        """Register evidence by path. Returns immediately with a provisional record when
        background=True; the authoritative SHA-256 is computed afterwards (see wait_hashes)."""
        p = Path(path).expanduser().resolve()
        if not p.is_file():
            raise CaseError(f"evidence not found or not a file: {p}")
        if self.root == p or self.root in p.parents:
            raise CaseError("evidence must live outside the case folder")
        st = p.stat()
        fingerprint = quick_fingerprint(p)
        with self._lock:
            records = self.list_evidence()
            for r in records:
                if r.fingerprint == fingerprint and r.path == str(p):
                    return r
            rec = EvidenceRecord(
                fingerprint=fingerprint,
                path=str(p),
                kind=kind,
                size=st.st_size,
                mtime_ns=st.st_mtime_ns,
                registered_at=utc_now_iso(),
                host_id=host_id,
            )
            records.append(rec)
            self._save_evidence(records)
            self.custody.append(
                "evidence_registered",
                actor=actor,
                path=str(p),
                kind=kind,
                size=st.st_size,
                mtime_ns=st.st_mtime_ns,
                fingerprint=fingerprint,
            )
        if background:
            self._pending.append(self._executor.submit(self._hash_job, fingerprint, actor))
            return rec
        self._hash_job(fingerprint, actor)
        return self.get_evidence(fingerprint)

    def _hash_job(self, fingerprint: str, actor: str | None) -> None:
        rec = self.get_evidence(fingerprint)
        p = Path(rec.path)
        started = time.monotonic()
        try:
            before = p.stat()
            digest = full_sha256(p)
            after = p.stat()
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise EvidenceChanged(f"evidence changed while hashing: {p}")
        except Exception as exc:
            self.custody.append(
                "evidence_hash_failed", actor=actor, fingerprint=fingerprint, error=str(exc)
            )
            raise
        with self._lock:
            records = self.list_evidence()
            for i, r in enumerate(records):
                if r.fingerprint == fingerprint:
                    records[i] = r.model_copy(update={"sha256": digest})
            self._save_evidence(records)
            self.custody.append(
                "evidence_hashed",
                actor=actor,
                fingerprint=fingerprint,
                sha256=digest,
                seconds=round(time.monotonic() - started, 3),
            )

    def wait_hashes(self, timeout: float | None = None) -> None:
        """Block until background hashing finishes; re-raises the first failure."""
        pending, self._pending = self._pending, []
        for fut in pending:
            fut.result(timeout=timeout)

    def verify_evidence(self, key: str, *, actor: str | None = None) -> EvidenceRecord:
        """Raise EvidenceChanged if the file no longer matches what was registered."""
        rec = self.get_evidence(key)
        try:
            check_unchanged(rec)
        except EvidenceChanged as exc:
            self.custody.append(
                "evidence_check_failed", actor=actor, fingerprint=rec.fingerprint, error=str(exc)
            )
            raise
        self.custody.append("evidence_checked", actor=actor, fingerprint=rec.fingerprint, ok=True)
        return rec
