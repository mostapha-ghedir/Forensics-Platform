"""Deep extractor: SAM local accounts with F-value decoding.

Provided artifacts: sam_account. Requires file_record (to locate the hive).

\\SAM\\Domains\\Account\\Users\\<hexRID> subkeys carry the F and V values.
The F-value layout follows the offsets documented across forensic tools
(RegRipper's samparse reads the same fields):
  0x08 FILETIME last logon          0x18 FILETIME password last set
  0x28 FILETIME last failed logon   0x30 u32 RID (cross-checked against the
  0x38 u16 account-control flags      subkey name; disagreements reported)
  0x40 u16 failed count, 0x42 u16 login count
Account-control flags: 0x0001 disabled, 0x0100 normal user,
0x0800 machine (workstation trust).

The V value's string table is read for the account name, full name and
comment only (offset/length pairs at 0x0C/0x10, 0x18/0x1C, 0x24/0x28,
data at +0xCC, UTF-16) — the hash area is deliberately NOT decoded: this
project does not extract secret material. Account creation is approximated
by the matching Users\\Names\\<name> subkey last-write (the Users key itself
is rewritten too often to be creation evidence); every row says which
approximation applies. The machine SID is not decoded, so sid stays null.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk
from dfp.disk.extractors.registry import _MAX_HIVE_BYTES, _wintime_to_dt

_MAX_ACCOUNTS = 4096
_RID_KEY_RE = re.compile(r"^[0-9A-Fa-f]{8}$")
_ACB_DISABLED = 0x0001
_ACB_NORMAL = 0x0100
_ACB_MACHINE = 0x0800


def parse_f_value(data: bytes) -> dict:
    """Decode the F value at the documented offsets; missing/zero fields stay
    None rather than being guessed."""
    out: dict = {}
    if len(data) < 0x44:
        return out

    def ft(off: int):
        raw = int.from_bytes(data[off : off + 8], "little", signed=False)
        return _wintime_to_dt(raw)

    out["last_login"] = ft(0x08)
    out["password_last_set"] = ft(0x18)
    out["last_failed_login"] = ft(0x28)
    out["rid"] = int.from_bytes(data[0x30:0x34], "little", signed=False) or None
    out["acb_flags"] = int.from_bytes(data[0x38:0x3A], "little", signed=False)
    out["failed_count"] = int.from_bytes(data[0x40:0x42], "little", signed=False)
    out["login_count"] = int.from_bytes(data[0x42:0x44], "little", signed=False)
    return out


def _v_string(data: bytes, off_field: int, len_field: int) -> str | None:
    """One V-value string: offset/length pair, data at +0xCC, UTF-16."""
    if len(data) < len_field + 4:
        return None
    off = int.from_bytes(data[off_field : off_field + 4], "little", signed=False)
    length = int.from_bytes(data[len_field : len_field + 4], "little", signed=False)
    if length == 0:
        return None
    if length > 512 or off + 0xCC + length > len(data):
        return None
    text = data[off + 0xCC : off + 0xCC + length].decode("utf-16-le", "replace")
    return text.rstrip("\x00") or None


def decode_sam_hive(blob: bytes, source_path: str, RegistryHive) -> list[dict]:
    """Users\\<RID> walk (F + V string table) -> sam_account rows."""
    import tempfile
    from pathlib import Path

    rows: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        hive_file = Path(td) / "sam.hive"
        hive_file.write_bytes(blob)
        try:
            reg = RegistryHive(str(hive_file))
        except Exception:
            return rows
        names_write: dict[str, object] = {}
        try:
            for sub in reg.get_key(r"\SAM\Domains\Account\Users\Names").iter_subkeys():
                names_write[sub.name] = _wintime_to_dt(int(sub.header.last_modified))
        except Exception:
            pass
        try:
            users = list(reg.get_key(r"\SAM\Domains\Account\Users").iter_subkeys())
        except Exception:
            return rows
        for sub in users[:_MAX_ACCOUNTS]:
            if not _RID_KEY_RE.match(sub.name or ""):
                continue  # the Names subkey and aliases are not accounts
            rid_from_key = int(sub.name, 16)
            f_dec: dict = {}
            v_blob: bytes | None = None
            try:
                for v in sub.iter_values(trim_values=False):
                    if v.name == "F" and isinstance(v.value, (bytes, bytearray)):
                        f_dec = parse_f_value(bytes(v.value))
                    elif v.name == "V" and isinstance(v.value, (bytes, bytearray)):
                        v_blob = bytes(v.value)
            except Exception:
                continue
            name = None
            fullname = None
            comment = None
            if v_blob:
                name = _v_string(v_blob, 0x0C, 0x10)
                fullname = _v_string(v_blob, 0x18, 0x1C)
                comment = _v_string(v_blob, 0x24, 0x28)
            if name is None:
                # fall back to matching the Names subkey by RID-position is
                # not possible without the type-field trick; report honestly
                name = f"(unreadable:{sub.name})"
            rid_from_f = f_dec.get("rid")
            rid_note = None
            if rid_from_f is not None and rid_from_f != rid_from_key:
                rid_note = f"F-value RID {rid_from_f} != subkey {rid_from_key}"
            acb = f_dec.get("acb_flags") or 0
            account_type = (
                "machine" if acb & _ACB_MACHINE else "user" if acb & _ACB_NORMAL else "other"
            )
            created_approx = names_write.get(name)
            rows.append(
                {
                    "source_path": source_path,
                    "rid": rid_from_key,
                    "name": name,
                    "sid": None,  # machine SID not decoded (see module docstring)
                    "account_type": account_type if f_dec else None,
                    "comment": comment or fullname,
                    "is_disabled": bool(acb & _ACB_DISABLED) if f_dec else None,
                    "is_hidden": (name or "").endswith("$"),
                    "last_login": f_dec.get("last_login"),
                    "password_last_set": f_dec.get("password_last_set"),
                    "last_failed_login": f_dec.get("last_failed_login"),
                    "failed_count": f_dec.get("failed_count"),
                    "note": (
                        "creation approximated by Users\\Names key last-write "
                        f"{created_approx.isoformat() if created_approx else 'unknown'}; "
                        "V hash area not decoded (no secrets extracted); machine SID "
                        "not decoded, sid is null"
                        + (f"; {rid_note}" if rid_note else "")
                    ),
                    "source_ref": f"sam:{name}+{sub.name}@{source_path}",
                }
            )
    return rows


class DiskSamAccounts:
    """Decode SAM accounts (names + F values) from the SAM hive."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        try:
            from regipy.registry import RegistryHive
        except ImportError as exc:
            raise ExtractorSkipped("regipy not installed (pip install regipy)") from exc

        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for row in files.to_pylist():
                if row.get("snapshot_id"):
                    continue
                path = (row.get("path") or "").lower()
                if not path.endswith("\\windows\\system32\\config\\sam"):
                    continue
                fs = _tsk.open_volume_fs(img, int(row.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(row["path"]), _MAX_HIVE_BYTES)
                if not blob or blob[:4] != b"regf":
                    continue
                rows.extend(decode_sam_hive(blob, row["path"], RegistryHive))
        finally:
            img.close()
        yield ExtractionResult(
            "sam_account",
            build_table(
                "sam_account",
                rows,
                evidence_key=ek,
                extractor_id="disk.samaccounts",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
