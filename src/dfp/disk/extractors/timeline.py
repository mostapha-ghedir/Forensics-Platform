"""Deep extractor: unified disk timeline (F.5).

Provided artifacts: timeline_event. Requires file_record, event_record,
usn_record, prefetch_entry, recycle_item.

Every timestamped disk artifact becomes one row in one table, so an
investigator can scroll a single ordered timeline (the API /timeline
endpoint serves this artifact). Each row keeps the entity_id of the artifact
row it came from in ref_entity_id, so provenance chains stay traceable.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table, parse_time

_EVENT_KINDS = {
    1102: "log_cleared",
    4624: "logon_success",
    4625: "logon_failure",
    4648: "logon_explicit",
    4672: "special_logon",
    4688: "process_created",
    4698: "task_created",
    4104: "powershell_scriptblock",
    7045: "service_installed",
    7036: "service_state",
    821: "shadow_copy_deleted",
    822: "shadow_copy_delete_failed",
    104: "log_cleared",
}


class DiskTimeline:
    """Derive the unified timeline from the other disk artifacts."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ek = request.evidence.cache_key
        max_events = int(request.params.get("max_events", 10_000))
        rows: list[dict] = []
        rows += self._from_file_records(request)
        rows += self._from_event_records(request)
        rows += self._from_usn_records(request)
        rows += self._from_prefetch(request)
        rows += self._from_recycle(request)
        rows += self._from_lnk(request)
        rows += self._from_jumplists(request)
        rows += self._from_vss(request)
        rows += self._from_browser(request)
        rows += self._from_prefetch_runs(request)
        rows += self._from_amcache(request)
        rows += self._from_shellbags(request)
        rows += self._from_bam(request)
        rows += self._from_srum(request)
        rows += self._from_command_history(request)
        rows += self._from_mru(request)
        rows += self._from_devices(request)
        rows += self._from_bits(request)
        rows += self._from_fw(request)
        rows += self._from_wer(request)
        rows += self._from_sam(request)
        rows += self._from_search(request)
        rows += self._from_sync(request)
        rows += self._from_ntfs_log(request)
        rows = sorted(rows, key=lambda r: (r["time"] is None, r["time"] or 0))
        rows = [r for r in rows if r["time"] is not None][:max_events]
        yield ExtractionResult(
            "timeline_event",
            build_table(
                "timeline_event",
                rows,
                evidence_key=ek,
                extractor_id="disk.timeline",
                extractor_version="0.3.0",
                run_id=request.run_id,
            ),
        )

    def _from_file_records(self, request: ExtractionRequest) -> list[dict]:
        files = request.artifacts.get("file_record")
        if files is None:
            return []
        out: list[dict] = []
        for r in files.to_pylist():
            if r.get("is_dir") or r.get("snapshot_id"):
                continue  # historical (VSS) rows would duplicate live events
            path = r.get("path") or r.get("name") or "?"
            deleted = " [deleted]" if r.get("is_deleted") else ""
            for tcol, kind in (("crtime", "file_created"), ("mtime", "file_modified")):
                if r.get(tcol) is not None:
                    out.append(
                        {
                            "time": r[tcol],
                            "source": "file_record",
                            "event_kind": kind,
                            "summary": f"{kind} {path}{deleted}",
                            "ref_entity_id": r["entity_id"],
                            "detail": json.dumps({"path": path, "size": r.get("size")}),
                            "source_ref": r.get("source_ref"),
                        }
                    )
            # the MFT extractor's SI/FN pairs are richer than TSK times: emit
            # them so timestomps are visible as timeline gaps/reorderings
            for tcol, kind in (
                ("si_crtime", "file_created_si"),
                ("si_mtime", "file_modified_si"),
                ("fn_crtime", "file_created_fn"),
                ("fn_mtime", "file_modified_fn"),
            ):
                if r.get(tcol) is not None:
                    out.append(
                        {
                            "time": r[tcol],
                            "source": "file_record",
                            "event_kind": kind,
                            "summary": f"{kind} {path}{deleted}",
                            "ref_entity_id": r["entity_id"],
                            "detail": json.dumps({"path": path}),
                            "source_ref": r.get("source_ref"),
                        }
                    )
        return out

    def _from_event_records(self, request: ExtractionRequest) -> list[dict]:
        events = request.artifacts.get("event_record")
        if events is None:
            return []
        out: list[dict] = []
        for r in events.to_pylist():
            if r.get("time") is None:
                continue
            kind = _EVENT_KINDS.get(int(r.get("event_id") or 0), "event")
            out.append(
                {
                    "time": r["time"],
                    "source": "event_record",
                    "event_kind": kind,
                    "summary": (f"{kind}: event {r.get('event_id')} in {r.get('channel')}"),
                    "ref_entity_id": r["entity_id"],
                    "detail": json.dumps(
                        {
                            "event_id": r.get("event_id"),
                            "channel": r.get("channel"),
                            "provider": r.get("provider"),
                            "record_id": r.get("record_id"),
                        }
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_usn_records(self, request: ExtractionRequest) -> list[dict]:
        usn = request.artifacts.get("usn_record")
        if usn is None:
            return []
        out: list[dict] = []
        for r in usn.to_pylist():
            if r.get("timestamp") is None:
                continue
            reasons = (r.get("reason_names") or "").split("|")
            if "FILE_DELETE" in reasons:
                kind = "file_deleted"
            elif "FILE_CREATE" in reasons:
                kind = "file_created"
            elif "RENAME_NEW_NAME" in reasons:
                kind = "file_renamed"
            else:
                kind = "file_changed"
            out.append(
                {
                    "time": r["timestamp"],
                    "source": "usn_record",
                    "event_kind": kind,
                    "summary": f"{kind} (USN): {r.get('name')}",
                    "ref_entity_id": r["entity_id"],
                    "detail": json.dumps({"name": r.get("name"), "reason": r.get("reason_names")}),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_prefetch(self, request: ExtractionRequest) -> list[dict]:
        pf = request.artifacts.get("prefetch_entry")
        if pf is None:
            return []
        out: list[dict] = []
        for r in pf.to_pylist():
            if r.get("last_run_time") is None:
                continue
            out.append(
                {
                    "time": r["last_run_time"],
                    "source": "prefetch_entry",
                    "event_kind": "program_run",
                    "summary": (
                        f"program_run (prefetch): {r.get('filename')} x{r.get('run_count')}"
                    ),
                    "ref_entity_id": r["entity_id"],
                    "detail": json.dumps(
                        {"filename": r.get("filename"), "run_count": r.get("run_count")}
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_recycle(self, request: ExtractionRequest) -> list[dict]:
        rc = request.artifacts.get("recycle_item")
        if rc is None:
            return []
        out: list[dict] = []
        for r in rc.to_pylist():
            if r.get("deleted_time") is None:
                continue
            out.append(
                {
                    "time": r["deleted_time"],
                    "source": "recycle_item",
                    "event_kind": "file_recycled",
                    "summary": f"file_recycled: {r.get('original_path')}",
                    "ref_entity_id": r["entity_id"],
                    "detail": json.dumps(
                        {
                            "original_path": r.get("original_path"),
                            "file_size": r.get("file_size"),
                        }
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_lnk(self, request: ExtractionRequest) -> list[dict]:
        """Shortcut target times — for deleted targets often the only
        timestamp evidence the file ever existed (the LNK survives)."""
        lnk = request.artifacts.get("lnk_entry")
        if lnk is None:
            return []
        out: list[dict] = []
        for r in lnk.to_pylist():
            for tcol, kind in (
                ("target_crtime", "shortcut_target_created"),
                ("target_mtime", "shortcut_target_modified"),
            ):
                if r.get(tcol) is not None:
                    out.append(
                        {
                            "time": r[tcol],
                            "source": "lnk_entry",
                            "event_kind": kind,
                            "summary": f"{kind} (lnk): {r.get('target_path')}",
                            "ref_entity_id": r["entity_id"],
                            "detail": json.dumps(
                                {
                                    "target_path": r.get("target_path"),
                                    "source_path": r.get("source_path"),
                                    "machine_id": r.get("machine_id"),
                                }
                            ),
                            "source_ref": r.get("source_ref"),
                        }
                    )
        return out

    def _from_jumplists(self, request: ExtractionRequest) -> list[dict]:
        """DestList last-modified times: when each destination was last
        used from its application."""
        jl = request.artifacts.get("jumplist_entry")
        if jl is None:
            return []
        out: list[dict] = []
        for r in jl.to_pylist():
            if r.get("last_modified") is None:
                continue
            out.append(
                {
                    "time": r["last_modified"],
                    "source": "jumplist_entry",
                    "event_kind": "app_usage",
                    "summary": (f"app_usage (jumplist {r.get('app_id')}): {r.get('target_path')}"),
                    "ref_entity_id": r["entity_id"],
                    "detail": json.dumps(
                        {
                            "app_id": r.get("app_id"),
                            "entry_kind": r.get("entry_kind"),
                            "target_path": r.get("target_path"),
                            "hostname": r.get("hostname"),
                        }
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_vss(self, request: ExtractionRequest) -> list[dict]:
        vs = request.artifacts.get("vss_snapshot")
        if vs is None:
            return []
        out: list[dict] = []
        for r in vs.to_pylist():
            if r.get("creation_time") is None:
                continue
            out.append(
                {
                    "time": r["creation_time"],
                    "source": "vss_snapshot",
                    "event_kind": "snapshot_created",
                    "summary": (
                        f"snapshot_created: {r.get('shadow_copy_id')} "
                        f"({r.get('divergent_blocks')} divergent blocks)"
                    ),
                    "ref_entity_id": r["entity_id"],
                    "detail": json.dumps(
                        {
                            "store_id": r.get("store_id"),
                            "machine": r.get("machine"),
                            "block_count": r.get("block_count"),
                        }
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_browser(self, request: ExtractionRequest) -> list[dict]:
        table = request.artifacts.get("browser_history")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("visit_time") or r.get("last_visit_time")
            if not when:
                continue
            if r.get("entry_kind") == "download":
                summary = f"downloaded {r.get('target_path') or r.get('url')}"
                kind = "browser_download"
            elif r.get("entry_kind") == "search":
                continue  # searches have no reliable timestamp of their own
            else:
                summary = f"visited {r.get('url')}"
                kind = "browser_visit"
            out.append(
                {
                    "time": when,
                    "source": f"browser:{r.get('browser')}",
                    "event_kind": kind,
                    "summary": summary,
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {"profile": r.get("profile"), "url": r.get("url")}, separators=(",", ":")
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_prefetch_runs(self, request: ExtractionRequest) -> list[dict]:
        """All v26/30 run times (not just the last) are execution timeline
        evidence: each entry in the run-times array is its own event."""
        table = request.artifacts.get("prefetch_entry")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            if not r.get("run_times"):
                continue
            try:
                times = json.loads(r["run_times"])
            except ValueError:
                continue
            for i, iso in enumerate(times[:8]):
                out.append(
                    {
                        "time": parse_time(iso),
                        "source": "prefetch",
                        "event_kind": "program_run",
                        "summary": f"{r.get('filename')} ran (run time {i + 1} of 8)",
                        "ref_entity_id": r.get("entity_id"),
                        "detail": json.dumps(
                            {"filename": r.get("filename"), "run_index": i},
                            separators=(",", ":"),
                        ),
                        "source_ref": r.get("source_ref"),
                    }
                )
        return out

    def _from_amcache(self, request: ExtractionRequest) -> list[dict]:
        table = request.artifacts.get("amcache_entry")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("link_time") or r.get("last_write")
            if not when:
                continue
            out.append(
                {
                    "time": when,
                    "source": "amcache",
                    "event_kind": "file_inventory",
                    "summary": f"amcache recorded {r.get('path') or r.get('file_name')}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {"path": r.get("path"), "sha1": r.get("sha1")},
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_shellbags(self, request: ExtractionRequest) -> list[dict]:
        table = request.artifacts.get("shellbag_entry")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("mod_time")
            if not when:
                continue
            out.append(
                {
                    "time": when,
                    "source": "shellbags",
                    "event_kind": "folder_accessed",
                    "summary": f"user browsed {r.get('slot_path')}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {"slot_path": r.get("slot_path"), "item_type": r.get("item_type")},
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_bam(self, request: ExtractionRequest) -> list[dict]:
        """BAM/DAM: per-user background execution (survives deletion)."""
        table = request.artifacts.get("bam_entry")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("last_run_time")
            if not when or r.get("snapshot_id"):
                continue
            out.append(
                {
                    "time": when,
                    "source": "bam_entry",
                    "event_kind": "program_run",
                    "summary": f"program_run (bam): {r.get('path')}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {"path": r.get("path"), "sid": r.get("sid")},
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_srum(self, request: ExtractionRequest) -> list[dict]:
        """SRUM usage rows: app activity with byte counts (exfil sizing)."""
        table = request.artifacts.get("srum_entry")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("time")
            if not when or not r.get("app_id"):
                continue
            app = str(r.get("app_id"))
            if not app.endswith(".exe") and "\\" not in app:
                continue  # inventory/package rows are not app executions
            out.append(
                {
                    "time": when,
                    "source": "srum_entry",
                    "event_kind": "app_activity",
                    "summary": f"app_activity (srum): {app}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {
                            "app_id": app,
                            "sid": r.get("user_sid"),
                            "bytes_sent": r.get("bytes_sent"),
                            "bytes_received": r.get("bytes_received"),
                        },
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_command_history(self, request: ExtractionRequest) -> list[dict]:
        """Timed shell commands (transcripts, zsh extended history)."""
        table = request.artifacts.get("command_history")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("command_time")
            if not when:
                continue  # untimed history stays in the source artifact
            out.append(
                {
                    "time": when,
                    "source": "command_history",
                    "event_kind": "shell_command",
                    "summary": f"shell_command ({r.get('kind')}): {str(r.get('command'))[:120]}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {
                            "command": r.get("command"),
                            "kind": r.get("kind"),
                            "username": r.get("username"),
                            "host": r.get("host"),
                        },
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_mru(self, request: ExtractionRequest) -> list[dict]:
        """Typed MRU entries where the binary carries a timestamp."""
        table = request.artifacts.get("mru_entry")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("entry_time")
            if not when:
                continue
            out.append(
                {
                    "time": when,
                    "source": "mru_entry",
                    "event_kind": "user_opened",
                    "summary": f"user_opened ({r.get('kind')}): {r.get('path')}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {"kind": r.get("kind"), "path": r.get("path")},
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_devices(self, request: ExtractionRequest) -> list[dict]:
        """Device first/last sightings (USB insertion bounds)."""
        table = request.artifacts.get("device_mount")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            for tcol, kind in (
                ("first_seen", "device_attached"),
                ("last_seen", "device_last_seen"),
            ):
                when = r.get(tcol)
                if not when:
                    continue
                out.append(
                    {
                        "time": when,
                        "source": "device_mount",
                        "event_kind": kind,
                        "summary": (
                            f"{kind}: {r.get('friendly_name') or r.get('device_id')}"
                        ),
                        "ref_entity_id": r.get("entity_id"),
                        "detail": json.dumps(
                            {
                                "source": r.get("source"),
                                "kind": r.get("kind"),
                                "serial": r.get("serial"),
                                "mount_point": r.get("mount_point"),
                            },
                            separators=(",", ":"),
                        ),
                        "source_ref": r.get("source_ref"),
                    }
                )
        return out

    def _from_bits(self, request: ExtractionRequest) -> list[dict]:
        """BITS job creation/modification with remote URL and local path."""
        table = request.artifacts.get("bits_job")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            for tcol, kind in (
                ("created_time", "bits_job_created"),
                ("modified_time", "bits_job_updated"),
            ):
                when = r.get(tcol)
                if not when:
                    continue
                out.append(
                    {
                        "time": when,
                        "source": "bits_job",
                        "event_kind": kind,
                        "summary": f"{kind}: {r.get('remote_url')} -> {r.get('local_path')}",
                        "ref_entity_id": r.get("entity_id"),
                        "detail": json.dumps(
                            {
                                "job_id": r.get("job_id"),
                                "remote_url": r.get("remote_url"),
                                "local_path": r.get("local_path"),
                                "bytes_total": r.get("bytes_total"),
                                "owner_sid": r.get("owner_sid"),
                            },
                            separators=(",", ":"),
                        ),
                        "source_ref": r.get("source_ref"),
                    }
                )
        return out

    def _from_fw(self, request: ExtractionRequest) -> list[dict]:
        """Firewall allow/drop decisions with the owning program."""
        table = request.artifacts.get("fw_event")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("time")
            if not when:
                continue
            action = (r.get("action") or "?").lower()
            out.append(
                {
                    "time": when,
                    "source": "fw_event",
                    "event_kind": f"fw_{action}",
                    "summary": (
                        f"fw_{action} {r.get('direction')} {r.get('protocol')} "
                        f"{r.get('local_ip')}:{r.get('local_port')} -> "
                        f"{r.get('remote_ip')}:{r.get('remote_port')}"
                    ),
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {
                            "program_path": r.get("program_path"),
                            "remote_ip": r.get("remote_ip"),
                            "remote_port": r.get("remote_port"),
                            "direction": r.get("direction"),
                        },
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_wer(self, request: ExtractionRequest) -> list[dict]:
        """WER crash reports: the app crashed at a time (execution proof)."""
        table = request.artifacts.get("wer_report")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("event_time")
            if not when or r.get("kind") != "wer_file":
                continue
            out.append(
                {
                    "time": when,
                    "source": "wer_report",
                    "event_kind": "app_crash",
                    "summary": f"app_crash (wer): {r.get('app_path') or r.get('app_name')}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {
                            "app_path": r.get("app_path"),
                            "event_type": r.get("event_type"),
                            "report_id": r.get("report_id"),
                        },
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_sam(self, request: ExtractionRequest) -> list[dict]:
        """SAM account timestamps (independent of the event log)."""
        table = request.artifacts.get("sam_account")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            for tcol, kind in (
                ("password_last_set", "account_password_set"),
                ("last_login", "account_login"),
                ("last_failed_login", "account_failed_login"),
            ):
                when = r.get(tcol)
                if not when:
                    continue
                out.append(
                    {
                        "time": when,
                        "source": "sam_account",
                        "event_kind": kind,
                        "summary": f"{kind}: {r.get('name')} (rid {r.get('rid')})",
                        "ref_entity_id": r.get("entity_id"),
                        "detail": json.dumps(
                            {"name": r.get("name"), "rid": r.get("rid")},
                            separators=(",", ":"),
                        ),
                        "source_ref": r.get("source_ref"),
                    }
                )
        return out

    def _from_search(self, request: ExtractionRequest) -> list[dict]:
        """Search-index crawl times: indexed (possibly since-deleted) files."""
        table = request.artifacts.get("search_entry")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("crawl_time")
            if not when:
                continue
            out.append(
                {
                    "time": when,
                    "source": "search_entry",
                    "event_kind": "file_indexed",
                    "summary": f"file_indexed: {r.get('path') or r.get('url')}",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {"url": r.get("url"), "work_id": r.get("work_id")},
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_sync(self, request: ExtractionRequest) -> list[dict]:
        """Cloud-sync last-activity bounds."""
        table = request.artifacts.get("sync_trace")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("last_activity")
            if not when:
                continue
            out.append(
                {
                    "time": when,
                    "source": "sync_trace",
                    "event_kind": "sync_activity",
                    "summary": f"sync_activity: {r.get('client')} ({r.get('sync_root')})",
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {"client": r.get("client"), "sync_root": r.get("sync_root")},
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out

    def _from_ntfs_log(self, request: ExtractionRequest) -> list[dict]:
        """$LogFile timestamped operations (independent of $MFT and USN)."""
        table = request.artifacts.get("ntfs_log_record")
        if table is None:
            return []
        out = []
        for r in table.to_pylist():
            when = r.get("timestamp")
            if not when:
                continue
            out.append(
                {
                    "time": when,
                    "source": "ntfs_log_record",
                    "event_kind": "ntfs_operation",
                    "summary": (
                        f"ntfs_operation: {r.get('redo_op')} {r.get('name') or ''}"
                    ).strip(),
                    "ref_entity_id": r.get("entity_id"),
                    "detail": json.dumps(
                        {
                            "redo_op": r.get("redo_op"),
                            "undo_op": r.get("undo_op"),
                            "mft_ref": r.get("mft_ref"),
                            "lsn": r.get("lsn"),
                        },
                        separators=(",", ":"),
                    ),
                    "source_ref": r.get("source_ref"),
                }
            )
        return out
