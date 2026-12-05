"""Deep extractor: removable-device and mounted-volume history.

Provided artifacts: device_mount. Requires file_record (to locate hives/logs).

Four sources, all stored on disk:
  * SYSTEM\\Enum\\USBSTOR — every USB storage device ever enumerated, with
    hardware ids, instance serials and FriendlyName values; key last-write
    times bound the (re)enumeration (approximate insertion evidence).
  * SYSTEM\\MountedDevices — volume GUIDs and the drive letters they were
    mounted at (\\DosDevices\\C:), plus the volume identity blobs.
  * UsrClass.dat MountPoints2 — per-user drive letters, volume GUIDs and
    network shares (##server#share) the shell navigated to.
  * \\Windows\\inf\\setupapi*.log — device-install section timestamps: the
    classic first-insertion date for a USB device serial.

Times: registry key last-writes are the best available bounds and are marked
approximate in the note; setupapi rows carry the section start time exactly.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk
from dfp.disk.extractors.registry import _HIVE_PATTERNS, _MAX_HIVE_BYTES, _wintime_to_dt

_MAX_LOG_BYTES = 32 * 1024 * 1024
_MAX_DEVICES = 20_000

_SETUPAPI_RE = re.compile(r"setupapi(\.dev)?\.log$", re.I)
_DEVICE_INSTALL_RE = re.compile(r"^>>>\s*\[Device Install.*?- (.+?)\]", re.I)
_SECTION_START_RE = re.compile(r"^>>>\s*Section start\s+(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")
# FVE volume mounts are excluded (they are partition identities, not devices)


def _key_children(reg, kp: str) -> list:
    try:
        return list(reg.get_key(kp).iter_subkeys())
    except Exception:
        return []


def _key_values(reg, kp: str):
    try:
        return list(reg.get_key(kp).iter_values(trim_values=False))
    except Exception:
        return []


def _usbstor_rows(reg, hive: str) -> list[dict]:
    """USBSTOR device instances: key tree Enum\\USBSTOR\\<hw>\\<serial>.

    The serial is the instance subkey name (its trailing &0 marks a fake
    serial — Windows-generated, not vendor-stamped); every row says so."""
    rows: list[dict] = []
    try:
        bases = reg.get_control_sets(r"Enum\USBSTOR")
    except Exception:
        bases = []
    if not bases:
        bases = [r"\Enum\USBSTOR"]
    for base in bases:
        for hw in _key_children(reg, base):
            if len(rows) >= _MAX_DEVICES:
                return rows
            hw_id = hw.name
            friendly = None
            for inst in _key_children(reg, f"{base}\\{hw.name}"):
                vals = {
                    v.name: v.value
                    for v in _key_values(reg, f"{base}\\{hw.name}\\{inst.name}")
                }
                friendly = vals.get("FriendlyName") or friendly
                serial = inst.name
                fake = serial.endswith("&0")
                when = _wintime_to_dt(int(inst.header.last_modified))
                rows.append(
                    {
                        "source": "usbstor",
                        "kind": "usb_storage",
                        "device_id": hw_id,
                        "serial": serial,
                        "friendly_name": _maybe_str(friendly),
                        "mount_point": None,
                        "first_seen": when,
                        "last_seen": when,
                        "user_sid": None,
                        "note": (
                            "instance key last-write bounds enumeration"
                            + ("; serial ends &0 (Windows-generated, not vendor-stamped)"
                               if fake else "")
                        ),
                        "source_ref": f"usbstor:{hw.name}\\{serial}@{hive}",
                    }
                )
    return rows


def _mounted_devices_rows(reg, hive: str) -> list[dict]:
    """\\DosDevices\\C: and \\??\\Volume{GUID} rows: the value NAME is the
    mount, the binary data the volume identity."""
    rows: list[dict] = []
    for v in _key_values(reg, r"\MountedDevices"):
        name = v.name or ""
        data = v.value if isinstance(v.value, (bytes, bytearray)) else None
        vol_id = None
        if data and len(data) >= 16:
            head = data[:4]
            if head == b"DMIO" or head == b"DMNP":
                vol_id = data[4:20].hex()
            else:
                vol_id = data[:16].hex()
        kind = "volume"
        mount = name
        if name.lower().startswith("\\dosdevices\\"):
            mount = name[12:]  # e.g. C:
        elif name.startswith("\\??\\"):
            mount = name
        else:
            kind = "other"
        rows.append(
            {
                "source": "mounteddevices",
                "kind": kind,
                "device_id": vol_id,
                "serial": None,
                "friendly_name": None,
                "mount_point": mount,
                "first_seen": None,
                "last_seen": None,
                "user_sid": None,
                "note": "MountedDevices carries no timestamps",
                "source_ref": f"mounteddevices:{name}@{hive}",
            }
        )
    return rows


def _mountpoints2_rows(reg, hive: str, source_path: str) -> list[dict]:
    """Per-user MountPoints2 subkeys: C:, {GUID} volumes, ##server#share."""
    rows: list[dict] = []
    for base in (
        r"\Local Settings\Software\Microsoft\Windows\CurrentVersion"
        r"\Explorer\MountPoints2",
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2",
    ):
        subs = _key_children(reg, base)
        if not subs:
            continue
        for sub in subs:
            when = _wintime_to_dt(int(sub.header.last_modified))
            name = sub.name
            if name.startswith("##"):
                kind = "netshare"
            elif name.startswith("{") and name.endswith("}"):
                kind = "volume"
            elif re.fullmatch(r"[A-Za-z]:", name or ""):
                kind = "volume"
            else:
                kind = "other"
            rows.append(
                {
                    "source": "mountpoints2",
                    "kind": kind,
                    "device_id": name if kind == "volume" else None,
                    "serial": None,
                    "friendly_name": None,
                    "mount_point": name.replace("#", "\\") if kind == "netshare" else name,
                    "first_seen": when,
                    "last_seen": when,
                    "user_sid": None,
                    "note": (
                        "per-user hive (user identity from the source path); "
                        "key last-write bounds shell navigation"
                    ),
                    "source_ref": f"mountpoints2:{name}@{source_path}",
                }
            )
        break
    return rows


def parse_setupapi_log(text: str) -> list[dict]:
    """setupapi device-install sections with their start timestamps."""
    rows: list[dict] = []
    current: dict | None = None
    for line in text.splitlines()[:400_000]:
        if len(line) > 2048:
            continue
        m = _DEVICE_INSTALL_RE.match(line)
        if m:
            current = {"device_id": m.group(1).strip()}
            continue
        m = _SECTION_START_RE.match(line)
        if m and current is not None:
            try:
                when = datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(
                    tzinfo=UTC
                )
            except ValueError:
                continue
            dev = current["device_id"]
            kind = "usb_storage" if dev.lower().startswith("usb") else "device"
            serial = dev.rsplit("\\", 1)[-1] if "\\" in dev else None
            rows.append(
                {
                    "source": "setupapi",
                    "kind": kind,
                    "device_id": dev,
                    "serial": serial,
                    "friendly_name": None,
                    "mount_point": None,
                    "first_seen": when,
                    "last_seen": when,
                    "user_sid": None,
                    "note": "setupapi section start = device installation time",
                    "source_ref": f"setupapi:{dev}@{when.isoformat()}",
                }
            )
            current = None
    return rows


def _maybe_str(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex()[:512]
    return str(value)[:512]


class DiskDevices:
    """Extract device/mount history from registry hives and setupapi logs."""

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
            wanted = []
            for row in files.to_pylist():
                if row.get("snapshot_id") or row.get("is_dir"):
                    continue
                path = (row.get("path") or "").lower()
                if _SETUPAPI_RE.search(path):
                    fs = _tsk.open_volume_fs(img, int(row.get("volume_offset") or 0))
                    if fs is not None:
                        blob = _tsk.read_file_bytes(
                            fs, _tsk.tsk_path(row["path"]), _MAX_LOG_BYTES
                        )
                        if blob:
                            rows.extend(
                                parse_setupapi_log(
                                    blob.decode("utf-8", "replace")
                                )
                            )
                    continue
                for pattern, name in _HIVE_PATTERNS:
                    if pattern.search(path) and name in ("SYSTEM", "UsrClass.dat"):
                        wanted.append((name, row["path"], row["volume_offset"]))
            with tempfile.TemporaryDirectory() as td:
                for name, path, offset in wanted:
                    fs = _tsk.open_volume_fs(img, offset)
                    if fs is None:
                        continue
                    blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(path), _MAX_HIVE_BYTES)
                    if not blob or blob[:4] != b"regf":
                        continue
                    hive_file = Path(td) / (name.replace(".", "_") + ".hive")
                    hive_file.write_bytes(blob)
                    try:
                        reg = RegistryHive(str(hive_file))
                    except Exception:
                        continue
                    if name == "SYSTEM":
                        rows.extend(_usbstor_rows(reg, name))
                        rows.extend(_mounted_devices_rows(reg, name))
                    else:
                        rows.extend(_mountpoints2_rows(reg, name, path))
        finally:
            img.close()
        yield ExtractionResult(
            "device_mount",
            build_table(
                "device_mount",
                rows,
                evidence_key=ek,
                extractor_id="disk.devices",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
