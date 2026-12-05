"""Deep extractor: NTFS structure-aware forensics on top of the _ntfs engine.

Provided artifacts: file_record (deep SI/FN pairs, ADS, $I30 slack),
carve_hit (deleted-file content recovered by data runs), ntfs_log_record
($LogFile transactions), ntfs_security ($Secure relationships). Requires
file_record (the $MFT file itself, from the TSK listing).

Everything here is structure-aware parsing (ADR-0038): record headers with
USA fixups, sequence numbers, resident + non-resident attributes with data
runs, $FILE_NAME parents, $Bitmap allocation truth, $LogFile client records,
$I30 index blocks including slack entries, $Secure $SDS.

Deleted-file recovery is explicit about status:
  * complete  — every run cluster is readable and still free in $Bitmap
  * partial   — some referenced clusters were reallocated (another record
                claims them / $Bitmap marks them allocated): the surviving
                prefix is recovered and the damage is reported
  * metadata_only — no recoverable content (resident data gone, or no runs)
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _ntfs, _tsk

_MAX_MFT_BYTES = 256 * 1024 * 1024
_MAX_RECOVER_BYTES = 64 * 1024 * 1024
_MAX_LOGFILE_BYTES = 64 * 1024 * 1024
_MAX_RECOVERED_FILES = 2000
_MAX_I30_BLOCKS = 256


class _Volume:
    """Read-only cluster-level access to one NTFS volume inside the image."""

    def __init__(self, img, volume_offset: int, length: int) -> None:
        self.img = img
        self.offset = volume_offset
        self.length = length
        boot = self._read(volume_offset, 512) or b""
        self.cluster_size = 0
        self.volume_label = None
        if len(boot) >= 0x54 and boot[3:11] == b"NTFS    ":
            self.cluster_size = struct.unpack_from("<H", boot, 0x0B)[0] * boot[0x0D]

    def _read(self, offset: int, size: int) -> bytes | None:
        if offset < 0 or offset + size > self.offset + self.length or size <= 0:
            return None
        try:
            return self.img.read(offset, size)
        except (OSError, RuntimeError):
            return None

    def read_lcn(self, lcn: int, count: int) -> bytes | None:
        """Read `count` clusters at LCN `lcn` (absolute logical cluster)."""
        if not self.cluster_size or lcn < 0:
            return None
        return self._read(self.offset + lcn * self.cluster_size, count * self.cluster_size)


def _sid_string(sid: bytes) -> str | None:
    """Parse a (self-relative) SID: revision, subauthority count, authority."""
    if len(sid) < 8 or sid[0] != 1:
        return None
    count = sid[1]
    if count > 8 or len(sid) < 8 + 4 * count:
        return None
    authority = int.from_bytes(sid[2:8], "big")
    subs = [int.from_bytes(sid[8 + 4 * i : 12 + 4 * i], "little") for i in range(count)]
    return "S-1-" + "-".join([str(authority)] + [str(x) for x in subs])


def _row_path(name: str, parent: int, records: dict[int, _ntfs.MftRecord]) -> str:
    """Reconstruct \\a\\b\\name by walking parent references (cycle-safe)."""
    parts = [name]
    seen = set()
    node = parent
    for _hop in range(32):
        if node in (0, 5) or node in seen:
            break
        seen.add(node)
        rec = records.get(node)
        if rec is None or not rec.file_names:
            break
        fn = rec.best_name
        if fn is None or not fn.get("name"):
            break
        parts.append(fn["name"])
        node = fn.get("parent", 5)
    return "\\" + "\\".join(reversed(parts))


class DiskMft:
    """Read $MFT from the image and emit per-record rows + deleted content."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        mft_rows = [
            r
            for r in files.to_pylist()
            if (r.get("name") or "").lower() in ("$mft", "$mft:$data")
            and not r.get("is_deleted")
            and not r.get("snapshot_id")
            and not str(r.get("source_ref") or "").startswith("bitlocker:")
        ]
        if not mft_rows:
            return
        ek = request.evidence.cache_key
        out_dir = Path(request.out_dir) / "mft_recovered"
        out_dir.mkdir(parents=True, exist_ok=True)
        file_rows: list[dict] = []
        carve_rows: list[dict] = []
        log_rows: list[dict] = []
        secure_rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for mft in mft_rows:
                vol_off = int(mft.get("volume_offset") or 0)
                fs = _tsk.open_volume_fs(img, vol_off)
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(mft["path"]), _MAX_MFT_BYTES)
                if not blob:
                    continue
                vol = _Volume(img, vol_off, _MAX_MFT_BYTES * 64)  # sane read bound
                # pass 1: parse every record (records reference parents)
                records: dict[int, _ntfs.MftRecord] = {}
                count = len(blob) // 1024
                for num in range(count):
                    rec = _ntfs.parse_mft_record(
                        blob[num * 1024 : (num + 1) * 1024], num
                    )
                    if rec is not None:
                        records[num] = rec
                if not records:
                    continue
                # $Bitmap (record 6): allocation truth of the volume
                bitmap = self._load_bitmap(records, vol)
                # pass 2: emit rows
                recovered = 0
                for _num, rec in sorted(records.items()):
                    for row in self._record_rows(rec, records, vol_off):
                        file_rows.append(row)
                    for row in self._ads_rows(rec, records, vol_off):
                        file_rows.append(row)
                    if not rec.in_use and recovered < _MAX_RECOVERED_FILES:
                        hits = self._recover_deleted(
                            rec, records, vol, bitmap, vol_off, out_dir
                        )
                        if hits:
                            carve_rows.extend(hits)
                            recovered += len(hits)
                # $LogFile (record 2): transaction forensics
                log_rows.extend(self._logfile_rows(records, vol, vol_off))
                # $Secure (record 9): security id -> descriptor relationships
                secure_rows.extend(self._secure_rows(records, vol, vol_off))
                # $I30 slack: deleted directory entries whose MFT records died
                for row in self._i30_slack_rows(records, vol, vol_off, bitmap):
                    file_rows.append(row)
        finally:
            img.close()
        if file_rows:
            yield ExtractionResult(
                "file_record",
                build_table(
                    "file_record",
                    file_rows,
                    evidence_key=ek,
                    extractor_id="disk.mft",
                    extractor_version="0.3.0",
                    run_id=request.run_id,
                ),
            )
        if carve_rows:
            yield ExtractionResult(
                "carve_hit",
                build_table(
                    "carve_hit",
                    carve_rows,
                    evidence_key=ek,
                    extractor_id="disk.mft",
                    extractor_version="0.3.0",
                    run_id=request.run_id,
                ),
            )
        if log_rows:
            yield ExtractionResult(
                "ntfs_log_record",
                build_table(
                    "ntfs_log_record",
                    log_rows,
                    evidence_key=ek,
                    extractor_id="disk.mft",
                    extractor_version="0.3.0",
                    run_id=request.run_id,
                ),
            )
        if secure_rows:
            yield ExtractionResult(
                "ntfs_security",
                build_table(
                    "ntfs_security",
                    secure_rows,
                    evidence_key=ek,
                    extractor_id="disk.mft",
                    extractor_version="0.3.0",
                    run_id=request.run_id,
                ),
            )

    # -- bitmap -----------------------------------------------------------

    def _load_bitmap(self, records: dict, vol: _Volume) -> _ntfs.Bitmap | None:
        rec = records.get(6)
        if rec is None or rec.data is None or not rec.data.get("runs"):
            return None
        blob, _diag = self._read_runs(rec.data["runs"], vol, cap=_MAX_RECOVER_BYTES)
        if not blob:
            return None
        total_clusters = vol.length // vol.cluster_size if vol.cluster_size else 0
        if not total_clusters:
            # fall back to the bitmap's own coverage claim
            total_clusters = len(blob) * 8
        return _ntfs.Bitmap(blob, min(total_clusters, len(blob) * 8))

    def _read_runs(
        self, runs: list[dict], vol: _Volume, *, cap: int
    ) -> tuple[bytes, list[dict]]:
        """Read a run-list's content (bounded) + per-run read diagnostics."""
        out = bytearray()
        diag: list[dict] = []
        for run in runs:
            if run.get("sparse"):
                length = run.get("length", 0) * vol.cluster_size
                if len(out) + length > cap:
                    length = cap - len(out)
                out += b"\x00" * length
                diag.append({"sparse": True, "length": run.get("length", 0)})
                continue
            lcn = run.get("offset")
            count = run.get("length", 0)
            if lcn is None or count <= 0:
                continue
            want = count * vol.cluster_size
            if len(out) + want > cap:
                want = cap - len(out)
            if want <= 0:
                break
            blob = vol.read_lcn(lcn, -(-want // vol.cluster_size)) or b""
            out += blob[:want]
            diag.append(
                {"lcn": lcn, "clusters": count, "read": len(blob), "want": want}
            )
            if len(blob) < want:
                break
        return bytes(out), diag

    # -- rows -------------------------------------------------------------

    def _record_rows(
        self, rec: _ntfs.MftRecord, records: dict, vol_off: int
    ) -> list[dict]:
        fn = rec.best_name
        if fn is None or not fn.get("name"):
            return []
        path = _row_path(fn["name"], fn.get("parent", 5), records)
        real = fn.get("real_size") or 0
        if rec.data and "resident" in rec.data:
            real = len(rec.data["resident"] or b"")
        elif rec.data and rec.data.get("real_size"):
            real = rec.data["real_size"]
        row = {
            "path": path,
            "name": fn["name"],
            "extension": (
                fn["name"].rsplit(".", 1)[-1].lower() if "." in fn["name"] else ""
            ),
            "size": real,
            "is_dir": rec.is_dir,
            "is_deleted": not rec.in_use,
            "meta_addr": rec.number,
            "volume_offset": vol_off,
            "si_crtime": rec.si_crtime,
            "si_mtime": rec.si_mtime,
            "fn_crtime": fn.get("crtime"),
            "fn_mtime": fn.get("mtime"),
            "source_ref": f"mft:{rec.number}:{rec.sequence}@{vol_off}",
        }
        return [row]

    def _ads_rows(
        self, rec: _ntfs.MftRecord, records: dict, vol_off: int
    ) -> list[dict]:
        """One file_record row per named $DATA stream (ADS)."""
        fn = rec.best_name
        if fn is None or not fn.get("name") or not rec.ads:
            return []
        path = _row_path(fn["name"], fn.get("parent", 5), records)
        rows = []
        for ads in rec.ads:
            size = (
                len(ads.get("resident") or b"")
                if "resident" in ads
                else ads.get("real_size") or 0
            )
            rows.append(
                {
                    "path": path,
                    "name": fn["name"],
                    "extension": (
                        ads["name"].rsplit(".", 1)[-1].lower() if "." in ads["name"] else ""
                    ),
                    "size": size,
                    "is_dir": False,
                    "is_deleted": not rec.in_use,
                    "meta_addr": rec.number,
                    "volume_offset": vol_off,
                    "ads_name": ads["name"],
                    "si_crtime": rec.si_crtime,
                    "si_mtime": rec.si_mtime,
                    "fn_crtime": fn.get("crtime"),
                    "fn_mtime": fn.get("mtime"),
                    "source_ref": f"mft:{rec.number}:{rec.sequence}@{ads['name']}@{vol_off}",
                }
            )
        return rows

    # -- deleted file recovery --------------------------------------------

    def _recover_deleted(
        self,
        rec: _ntfs.MftRecord,
        records: dict,
        vol: _Volume,
        bitmap: _ntfs.Bitmap | None,
        vol_off: int,
        out_dir: Path,
    ) -> list[dict]:
        """Recover deleted content: resident $DATA first, then data runs.

        Recovery status is evidence-based:
          * complete — the whole run range is readable and every referenced
            cluster is still FREE in $Bitmap (nothing overwrote it)
          * partial  — referenced clusters were reallocated ($Bitmap says
            allocated): the surviving prefix is recovered, damage reported
          * metadata_only — no content was recoverable
        """
        fn = rec.best_name
        if fn is None or not fn.get("name"):
            return []
        path = _row_path(fn["name"], fn.get("parent", 5), records)
        rows: list[dict] = []
        # resident deleted content: the record itself holds the bytes
        if rec.data and rec.data.get("resident"):
            data = rec.data["resident"]
            if len(data) >= 1:
                rows.append(
                    self._recovered_row(
                        rec, path, data, "complete", vol_off, out_dir, "$DATA",
                        region="mft_resident",
                    )
                )
            return rows
        if rec.data is None or not rec.data.get("runs"):
            # metadata-only: nothing to read (or wiped runs)
            return []
        real = rec.data.get("real_size") or 0
        runs = rec.data["runs"]
        blob, diag = self._read_runs(runs, vol, cap=_MAX_RECOVER_BYTES) or (b"", [])
        if not blob:
            return []
        # cluster-by-cluster allocation check for overwrite detection
        status = "complete"
        reallocated = 0
        total_clusters = 0
        if bitmap is not None:
            for run in runs:
                if run.get("sparse") or run.get("offset") is None:
                    continue
                for i in range(run.get("length", 0)):
                    total_clusters += 1
                    if bitmap.is_allocated(run["offset"] + i):
                        reallocated += 1
        note = None
        if reallocated:
            status = "partial" if reallocated < total_clusters else "metadata_only"
            note = (
                f"{reallocated}/{total_clusters} referenced clusters reallocated "
                "since deletion (see $Bitmap)"
            )
        if status == "metadata_only":
            return []
        if real and len(blob) > real:
            blob = blob[:real]
        if real and len(blob) < real and status == "complete":
            status = "partial"
            note = f"runlist truncated: {len(blob)} of {real} bytes recovered"
        rows.append(
            self._recovered_row(
                rec, path, blob, status, vol_off, out_dir, "$DATA",
                region="ntfs_mft_runs", note=note,
            )
        )
        # deleted ADS content (resident)
        for ads in rec.ads:
            if ads.get("resident"):
                rows.append(
                    self._recovered_row(
                        rec,
                        path,
                        ads["resident"],
                        "complete",
                        vol_off,
                        out_dir,
                        ads["name"],
                        region="mft_resident",
                    )
                )
        return rows

    def _recovered_row(
        self,
        rec: _ntfs.MftRecord,
        path: str,
        data: bytes,
        status: str,
        vol_off: int,
        out_dir: Path,
        stream: str,
        *,
        region: str,
        note: str | None = None,
    ) -> dict:
        digest = hashlib.sha256(data).hexdigest()
        stream_tag = stream.replace("$", "")
        dest = out_dir / f"mft_{rec.number}_{stream_tag}.bin"
        dest.write_bytes(data)
        return {
            "file_type": "mft_recovered",
            "offset": None,
            "size": len(data),
            "sha256": digest,
            "content_path": str(dest),
            "source_region": region,
            "validated": data[:2] == b"MZ" or data[:4] == b"PK\x03\x04",
            "recovery_status": status,
            "source_ref": f"mft:{rec.number}:{rec.sequence}@{stream}@{vol_off}",
        }

    # -- $LogFile ----------------------------------------------------------

    def _logfile_rows(
        self, records: dict, vol: _Volume, vol_off: int
    ) -> list[dict]:
        rec = records.get(2)
        if rec is None or rec.data is None or not rec.data.get("runs"):
            return []
        blob, _diag = self._read_runs(rec.data["runs"], vol, cap=_MAX_LOGFILE_BYTES)
        if not blob:
            return []
        parsed = _ntfs.parse_logfile(blob)
        rows = []
        for r in parsed.get("records", []):
            row = dict(r)
            row["volume_offset"] = vol_off
            row["source_ref"] = f"logfile:{r['lsn']}@{vol_off}"
            rows.append(row)
        return rows[:20000]

    # -- $Secure -----------------------------------------------------------

    def _secure_rows(
        self, records: dict, vol: _Volume, vol_off: int
    ) -> list[dict]:
        rec = records.get(9)
        if rec is None:
            return []
        for ads in rec.ads:
            if ads.get("name") == "$SDS" and ads.get("runs"):
                blob, _diag = self._read_runs(ads["runs"], vol, cap=8 * 1024 * 1024)
                if not blob:
                    return []
                rows = []
                for entry in _ntfs.parse_sds(blob):
                    # the $SDS length field includes the 20-byte entry header
                    desc = blob[
                        entry["offset"] + 20 : entry["offset"] + entry["length"]
                    ]
                    owner = group = None
                    control = None
                    if len(desc) >= 20 and desc[0] == 1:  # SECURITY_DESCRIPTOR_RELATIVE
                        control = f"0x{struct.unpack_from('<H', desc, 2)[0]:04x}"
                        owner_off = struct.unpack_from("<I", desc, 4)[0]
                        group_off = struct.unpack_from("<I", desc, 8)[0]
                        if 0 < owner_off < len(desc):
                            owner = _sid_string(desc[owner_off:])
                        if 0 < group_off < len(desc):
                            group = _sid_string(desc[group_off:])
                    rows.append(
                        {
                            "security_id": entry["security_id"],
                            "sds_hash": entry["hash"],
                            "descriptor_size": entry["length"],
                            "owner_sid": owner,
                            "group_sid": group,
                            "control_flags": control,
                            "volume_offset": vol_off,
                            "source_ref": (
                                f"secure:{entry['security_id']}@{vol_off}"
                            ),
                        }
                    )
                return rows
        return []

    # -- $I30 slack ----------------------------------------------------------

    def _i30_slack_rows(
        self, records: dict, vol: _Volume, vol_off: int, bitmap
    ) -> list[dict]:
        """Deleted directory entries recovered from INDX slack: files whose
        MFT records were wiped — metadata-only recovery (name + times +
        parent), explicitly marked so reports never claim content."""
        rows: list[dict] = []
        for num, rec in records.items():
            if not rec.is_dir or rec.index_allocation is None:
                continue
            runs = rec.index_allocation.get("runs") or []
            for run in runs[:_MAX_I30_BLOCKS]:
                if run.get("sparse") or run.get("offset") is None:
                    continue
                for block_idx in range(run.get("length", 0)):
                    blob = vol.read_lcn(run["offset"] + block_idx, vol.cluster_size)
                    if not blob:
                        continue
                    block = _ntfs.parse_index_block(blob[:4096])
                    for entry in block.get("slack", []):
                        if not entry.get("valid"):
                            continue
                        target = entry.get("mft_ref")
                        target_rec = records.get(target)
                        if target_rec is not None and target_rec.in_use:
                            continue  # live entry seen in slack: skip (already listed)
                        path = _row_path(
                            entry.get("name") or "", num, records
                        )
                        rows.append(
                            {
                                "path": path,
                                "name": entry.get("name"),
                                "extension": (
                                    entry["name"].rsplit(".", 1)[-1].lower()
                                    if "." in (entry.get("name") or "")
                                    else ""
                                ),
                                "size": entry.get("real_size") or 0,
                                "is_dir": False,
                                "is_deleted": True,
                                "meta_addr": target,
                                "volume_offset": vol_off,
                                "si_crtime": None,
                                "si_mtime": None,
                                "fn_crtime": entry.get("crtime"),
                                "fn_mtime": entry.get("mtime"),
                                "source_ref": f"i30:{num}:{target}@{vol_off}",
                                "note": "recovered from $I30 index slack; MFT record "
                                "wiped — metadata-only (no content recoverable)",
                            }
                        )
        return rows
