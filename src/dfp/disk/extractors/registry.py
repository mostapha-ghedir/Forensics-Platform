"""Deep extractor: registry values from hives found on disk.

Provided artifacts: registry_value, service_entry, bam_entry. Requires
file_record (ADR-0020 reuse). v0.4.0 adds control-set-relative coverage:
LSA (notification packages, RunAsPPL), Terminal Server/RDP enablement,
firewall profile state, WDigest credential caching, timezone context and
event-log retention, plus Defender Real-Time Protection / Policy Manager,
policy-Run keys and the screen-saver ASEP.

Coverage (disk-pack plan F.2): Run/RunOnce (HKLM+HKCU), AppInit/AppCert,
IFEO, Defender exclusions, PowerShell execution/script-block-logging policy,
MountedDevices, USBSTOR device instances, MUICache, WordWheelQuery,
RecentDocs, ComDlg32 Open/LastVisited MRUs, PuTTY/WinSCP saved sessions,
UserAssist (ROT13 names decoded, run counts), ShimCache (AppCompatCache
decoded via the Mandiant parser shipped by regipy), typed services
(``service_entry``) and Background Activity Moderator entries
(``bam_entry``).

Decoders are regipy (MIT, in-process per ADR-0032): ShimCacheParser is the
Mandiant Apache-2.0 parser vendored by regipy. Shellbags needs pyfwsi
(regipy[full]) and stays out of scope, noted per-row where relevant.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Iterable
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk


def _raw_bytes(value) -> bytes | None:
    """Normalize a regipy value payload to bytes: regipy hands back
    REG_BINARY as a hex string on some paths and QWORD as an int."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, int):
        return struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return value.encode("utf-8", "replace")
    return None


# Hive locations worth reading (case-insensitive suffix match on the path).
_HIVE_PATTERNS = [
    (re.compile(r"\\windows\\system32\\config\\software$", re.I), "SOFTWARE"),
    (re.compile(r"\\windows\\system32\\config\\system$", re.I), "SYSTEM"),
    (re.compile(r"\\windows\\system32\\config\\sam$", re.I), "SAM"),
    (re.compile(r"\\windows\\system32\\config\\security$", re.I), "SECURITY"),
    (re.compile(r"\\users\\[^\\]+\\ntuser\.dat$", re.I), "NTUSER.DAT"),
    (
        re.compile(r"\\users\\[^\\]+\\appdata\\local\\microsoft\\windows\\usrclass\.dat$", re.I),
        "UsrClass.dat",
    ),
    (re.compile(r"\\windows\\appcompat\\programs\\amcache\.hve$", re.I), "Amcache.hve"),
]

_MAX_HIVE_BYTES = 400 * 1024 * 1024

# Flat key reads: (hive, key path). The value set of the key becomes rows;
# keys that exist with no values still produce an existence row.
_FLAT_KEYS = {
    "SOFTWARE": [
        r"\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",  # AppInit_DLLs
        r"\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCertDlls",
        r"\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
        r"\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions",
        r"\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
        r"\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        r"\SOFTWARE\Microsoft\Windows Defender\Policy Manager",
        r"\SOFTWARE\Policies\Microsoft\Windows\PowerShell",  # ExecutionPolicy
        r"\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        r"\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",  # Shell/Userinit/System
        r"\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"\SOFTWARE\Microsoft\Windows NT\CurrentVersion",  # InstallDate, ProductName
        r"\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved",
    ],
    "SAM": [
        r"\SAM\Domains\Account\Users\Names",
    ],
    "NTUSER.DAT": [
        r"\Software\Microsoft\Windows\CurrentVersion\Run",
        r"\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
        r"\Software\Policies\Microsoft\Windows\PowerShell",
        r"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"\Control Panel\Desktop",  # SCRNSAVE.EXE persistence
    ],
    "UsrClass.dat": [
        r"\Local Settings\Software\Microsoft\Windows\CurrentVersion\Run",
        r"\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    ],
    "Amcache.hve": [
        r"\Root\InventoryApplicationFile",
    ],
    "SECURITY": [],
}

# Recursive key reads: every descendant's values become rows (capped).
# The value NAME is the evidence for MRU-style keys (PuTTY/WinSCP sessions,
# USBSTOR device instances), so rows carry it in value_name.
_RECURSIVE_KEYS = {
    "SOFTWARE": [
        # real SYSTEM hives carry these directly under the hive root (the
        # loader maps the root cell to HKLM\SYSTEM); control sets are read
        # through get_control_sets (CurrentControlSet is a mount-time link)
        r"\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ],
    "SYSTEM": [
        r"\MountedDevices",
        r"\Enum\USBSTOR",  # device instances: value names carry the evidence
    ],
    "NTUSER.DAT": [
        r"\Software\SimonTatham\PuTTY\Sessions",
        r"\Software\Martin Prikryl\WinSCP 2\Sessions",
    
        r'\Software\Microsoft\Terminal Server Client\Servers',  # RDP targets
        # HKCU COM server overrides (InprocServer32 defaults): hijacking
        # evidence — compared against HKLM's classes by correlation signals
        r'\Software\Classes\CLSID',],
}

_START_NAMES = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}

# Control-set-relative keys (a raw SYSTEM hive roots control sets directly;
# CurrentControlSet is a mount-time link, so every control set is read).
_CS_KEYS = [
    r"Control\Lsa",  # Notification Packages (T1546.014), RunAsPPL
    r"Control\Terminal Server",  # fDenyTSConnections: RDP enabled/disabled
    r"Control\Terminal Server\WinStations\RDP-Tcp",  # RDP listener config
    r"Control\TimeZoneInformation",  # zone context for timestamp interpretation
    r"Control\SecurityProviders\WDigest",  # UseLogonCredential (creddump prep)
    r"Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
    r"Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
    r"Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    r"Services\EventLog\System",  # channel retention (log clearing context)
    r"Services\EventLog\Security",
]


def _wintime_to_dt(ft: int):
    """Windows FILETIME (100 ns since 1601) -> UTC datetime; None on zero."""
    if not ft:
        return None
    from datetime import UTC, datetime

    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


class DiskRegistry:
    """Parse hives found in file_record rows and extract curated key values."""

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
        out_dir = Path(request.out_dir) / "hives"
        out_dir.mkdir(parents=True, exist_ok=True)
        rows: list[dict] = []
        service_rows: list[dict] = []
        bam_rows: list[dict] = []
        amcache_rows: list[dict] = []
        shellbag_rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            hives = self._locate_hives(files)
            for name, path, offset in hives:
                got = self._extract_hive(request, img, name, path, offset, out_dir, RegistryHive)
                rows.extend(got[0])
                service_rows.extend(got[1])
                bam_rows.extend(got[2])
                amcache_rows.extend(got[3])
                shellbag_rows.extend(got[4])
        finally:
            img.close()
        yield ExtractionResult(
            "registry_value",
            build_table(
                "registry_value",
                rows,
                evidence_key=ek,
                extractor_id="disk.registry",
                extractor_version="0.4.0",
                run_id=request.run_id,
            ),
        )
        if amcache_rows:
            yield ExtractionResult(
                "amcache_entry",
                build_table(
                    "amcache_entry",
                    amcache_rows,
                    evidence_key=ek,
                    extractor_id="disk.registry",
                    extractor_version="0.4.0",
                    run_id=request.run_id,
                ),
            )
        if shellbag_rows:
            yield ExtractionResult(
                "shellbag_entry",
                build_table(
                    "shellbag_entry",
                    shellbag_rows,
                    evidence_key=ek,
                    extractor_id="disk.registry",
                    extractor_version="0.4.0",
                    run_id=request.run_id,
                ),
            )
        yield ExtractionResult(
            "service_entry",
            build_table(
                "service_entry",
                service_rows,
                evidence_key=ek,
                extractor_id="disk.registry",
                extractor_version="0.4.0",
                run_id=request.run_id,
            ),
        )
        if bam_rows:
            yield ExtractionResult(
                "bam_entry",
                build_table(
                    "bam_entry",
                    bam_rows,
                    evidence_key=ek,
                    extractor_id="disk.registry",
                    extractor_version="0.4.0",
                    run_id=request.run_id,
                ),
            )

    def _locate_hives(self, files) -> list[tuple[str, str, int]]:
        """(hive name, tsk path, volume offset) for every known hive location.
        Historical (VSS-snapshot) rows are excluded: their content lives in
        the snapshot's stored blocks, not at the live volume offset — the
        VSS extractor decodes them from the reconstructed view."""
        out = []
        for row in files.to_pylist():
            if row.get("snapshot_id"):
                continue
            path = (row.get("path") or "").lower()
            for pattern, name in _HIVE_PATTERNS:
                if pattern.search(path):
                    out.append((name, row["path"], int(row.get("volume_offset") or 0)))
        return out

    def _extract_hive(self, request, img, name, path, volume_offset, out_dir, RegistryHive):
        """Returns (registry_value rows, service_entry rows, bam_entry rows)."""
        rows: list[dict] = []
        service_rows: list[dict] = []
        bam_rows: list[dict] = []
        fs = _tsk.open_volume_fs(img, volume_offset)
        if fs is None:
            return rows, service_rows, bam_rows
        blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(path), _MAX_HIVE_BYTES)
        if blob is None or blob[:4] != b"regf":
            return rows, service_rows, bam_rows
        return extract_hive_rows(
            blob, name, path, volume_offset, out_dir, RegistryHive, request.params
        )



    # -- flat / recursive reads -------------------------------------------------

    def _control_set_keys(self, reg, hive: str) -> list[dict]:
        """Control-set-relative keys (LSA, RDP, firewall, WDigest, timezone,
        event-log retention) read under every control set present: these are
        where defense-tampering and credential-access prep leave values."""
        try:
            bases = reg.get_control_sets("")
        except Exception:
            bases = []
        if not bases:
            bases = [r"\ControlSet001", r"\CurrentControlSet"]
        rows: list[dict] = []
        for base in bases:
            root = base.rstrip("\\")
            for rel in _CS_KEYS:
                rows.extend(self._read_key(reg, hive, f"{root}\\{rel}"))
        return rows

    @staticmethod
    def _shape_variants(hive: str, kp: str) -> list[str]:
        """Real hive files root the mount key's children directly (a SOFTWARE
        hive's first subkey is Microsoft, not SOFTWARE — the mount name comes
        from the loader); partial hives and some images keep the prefixed
        shape. Try both."""
        mount = {"SOFTWARE": "SOFTWARE", "SYSTEM": "SYSTEM"}.get(hive)
        if not mount:
            return [kp]
        prefix = "\\" + mount + "\\"
        if kp.startswith(prefix):
            return [kp, kp[len(prefix) :]]
        return [kp, prefix + kp]

    def _read_key_any_shape(self, reg, hive, kp) -> list[dict]:
        rows: list[dict] = []
        for candidate in self._shape_variants(hive, kp):
            got = self._read_key(reg, hive, candidate)
            if got:
                rows.extend(got)
                break  # same key in one shape only; first hit wins
        return rows

    def _walk_key_any_shape(self, reg, hive, kp, *, depth, budget) -> list[dict]:
        rows: list[dict] = []
        for candidate in self._shape_variants(hive, kp):
            got = self._walk_key(reg, hive, candidate, depth=depth, budget=budget)
            if got:
                rows.extend(got)
                break
        return rows

    def _read_key(self, reg, hive, kp) -> list[dict]:
        """Values of one key; the key's existence is recorded even with none."""
        try:
            key = reg.get_key(kp)
        except Exception:
            return []
        last_write = _wintime_to_dt(int(key.header.last_modified))
        try:
            values = list(key.iter_values(trim_values=False))
        except Exception:
            values = []
        if not values:
            return [
                {
                    "hive": hive,
                    "key_path": kp,
                    "value_name": None,
                    "value_type": None,
                    "value_data": None,
                    "last_write": last_write,
                    "source_ref": f"hive:{hive}+{kp}",
                }
            ]
        return [
            {
                "hive": hive,
                "key_path": kp,
                "value_name": v.name,
                "value_type": str(v.value_type),
                "value_data": _value_repr(v.value),
                "last_write": last_write,
                "source_ref": f"hive:{hive}+{kp}+{v.name}",
            }
            for v in values
        ]

    def _walk_key(self, reg, hive, kp, *, depth: int, budget: int) -> list[dict]:
        """Every value of the key and its descendants (capped): MRU/session
        keys where the VALUE NAME is the evidence (PuTTY sessions, USBSTOR
        device instances)."""
        rows: list[dict] = []
        stack: list[tuple[str, int]] = [(kp, 0)]
        while stack and len(rows) < budget:
            cur, d = stack.pop()
            try:
                key = reg.get_key(cur)
            except Exception:
                continue
            last_write = _wintime_to_dt(int(key.header.last_modified))
            try:
                for v in key.iter_values(trim_values=False):
                    rows.append(
                        {
                            "hive": hive,
                            "key_path": cur,
                            "value_name": v.name,
                            "value_type": str(v.value_type),
                            "value_data": _value_repr(v.value),
                            "last_write": last_write,
                            "source_ref": f"hive:{hive}+{cur}+{v.name}",
                        }
                    )
            except Exception:
                pass
            if d < depth:
                try:
                    for sub in key.iter_subkeys():
                        stack.append((f"{cur}\\{sub.name}", d + 1))
                except Exception:
                    pass
        return rows

    # -- typed decoders ----------------------------------------------------------

    def _services(self, reg, hive: str) -> list[tuple[str, list[dict]]]:
        """One service_entry row per Services\\<name> subkey, for every control
        set present. The registry lists every service on the host (not just
        new installs like evtx 7045), so persistence survives log rotation."""
        try:
            bases = reg.get_control_sets("Services")
        except Exception:
            bases = []
        if not bases:
            bases = [r"\CurrentControlSet\Services"]  # mount-time-link-only hive
        out: list[tuple[str, list[dict]]] = []
        for base in bases:
            rows: list[dict] = []
            try:
                svc_root = reg.get_key(base)
            except Exception:
                continue
            try:
                subs = list(svc_root.iter_subkeys())
            except Exception:
                continue
            for sub in subs:
                kp = f"{base}\\{sub.name}"
                last_write = _wintime_to_dt(int(sub.header.last_modified))
                vals = {}
                try:
                    for v in sub.iter_values(trim_values=False):
                        vals[v.name] = v.value
                except Exception:
                    pass
                start = vals.get("Start")
                stype = vals.get("Type")
                rows.append(
                    {
                        "hive": hive,
                        "key_path": kp,
                        "name": sub.name,
                        "display_name": _maybe_str(vals.get("DisplayName")),
                        "image_path": _maybe_str(vals.get("ImagePath")),
                        "start_type": start if isinstance(start, int) else None,
                        "start_type_name": _START_NAMES.get(
                            start if isinstance(start, int) else -1
                        ),
                        "service_type": _service_type_name(stype),
                        "description": _maybe_str(vals.get("Description")),
                        "last_write": last_write,
                        "source_ref": f"hive:{hive}+{kp}",
                    }
                )
            out.append((base, rows))
        return out

    def _shimcache(self, reg, hive: str) -> list[dict]:
        """AppCompatCache entries (one registry_value row per entry): the
        decoder is the Mandiant parser shipped by regipy. `executed` is only
        present in Win8-family formats (CSRSS flag); Win10 carries no reliable
        exec bit and is reported as such."""
        from regipy.plugins.system.external.ShimCacheParser import (
            get_shimcache_entries,
        )

        rows: list[dict] = []
        try:
            bases = reg.get_control_sets(r"Control\Session Manager\AppCompatCache")
        except Exception:
            bases = []
        if not bases:
            bases = [r"\CurrentControlSet\Control\Session Manager\AppCompatCache"]
        for kp in bases:
            try:
                key = reg.get_key(kp)
            except Exception:
                continue
            try:
                blob = next(
                    v.value
                    for v in key.iter_values(trim_values=False)
                    if v.name == "AppCompatCache"
                )
            except Exception:
                continue
            blob = _raw_bytes(blob)
            if not blob:
                continue
            try:
                entries = list(get_shimcache_entries(blob))
            except Exception:
                continue
            for i, entry in enumerate(entries):
                executed = entry.get("exec_flag", "unknown")
                when = entry.get("last_mod_date")
                rows.append(
                    {
                        "hive": hive,
                        "key_path": kp,
                        "value_name": entry.get("path"),
                        "value_type": "REG_BINARY(decoded)",
                        "value_data": (
                            f"executed={executed}, last_modified="
                            f"{when.isoformat() if when else None}"
                        ),
                        "last_write": when,
                        "source_ref": f"shimcache:{hive}+{i}",
                    }
                )
        return rows

    def _bam(self, reg, hive: str) -> list[dict]:
        """Background Activity Moderator: per-SID executable paths with
        last-run FILETIMEs (the value NAME is the path, the data starts with
        the FILETIME). Both the real shape (Services\\bam\\State\\UserData)
        and the older/regipy shape (Services\\bam\\UserSettings) are walked,
        under every control set."""
        bam_relatives = [
            r"Services\bam\State\UserData",
            r"Services\bam\State\UserSettings",
            r"Services\bam\UserSettings",
            # Desktop Activity Moderator: same value layout, throttled desktop
            # app execution history
            r"Services\dam\State\UserData",
            r"Services\dam\UserData",
        ]
        bases: list[str] = []
        try:
            bases = reg.get_control_sets("")
        except Exception:
            bases = []
        if not bases:
            bases = [r"\CurrentControlSet", r"\ControlSet001"]
        roots = [b.rstrip("\\") + "\\" + rel for b in bases for rel in bam_relatives]
        rows: list[dict] = []
        for base in roots:
            try:
                key = reg.get_key(base)
            except Exception:
                continue
            try:
                sids = list(key.iter_subkeys())
            except Exception:
                continue
            for sid_key in sids:
                kp = f"{base}\\{sid_key.name}"
                try:
                    for v in sid_key.iter_values(trim_values=False):
                        if v.name in ("SequenceNumber", "Version"):
                            continue
                        data = _raw_bytes(v.value)
                        if data is None or len(data) < 8:
                            continue
                        when = _wintime_to_dt(int.from_bytes(data[:8], "little", signed=False))
                        if when is None:
                            continue
                        rows.append(
                            {
                                "sid": sid_key.name,
                                "path": v.name,
                                "last_run_time": when,
                                "hive": hive,
                                "key_path": kp,
                                "source_ref": f"bam:{kp}+{v.name}",
                            }
                        )
                except Exception:
                    continue
        return rows

    def _userassist(self, reg, hive: str) -> list[dict]:
        """UserAssist: ROT13-decoded program ids with run counts (regipy
        plugin). One registry_value row per launched program: the run count
        and timestamps are the execution evidence the plan asks for."""
        from regipy.plugins.ntuser.user_assist import UserAssistPlugin

        try:
            plugin = UserAssistPlugin(reg)
            plugin.run()
            entries = plugin.entries or []
        except Exception:
            return []
        rows: list[dict] = []
        for e in entries:
            when = e.get("timestamp")
            rows.append(
                {
                    "hive": hive,
                    "key_path": r"\Software\Microsoft\Windows\CurrentVersion\Explorer"
                    r"\UserAssist",
                    "value_name": e.get("name"),
                    "value_type": "REG_BINARY(decoded)",
                    "value_data": (
                        f"run_count={e.get('run_counter')}, "
                        f"focus_count={e.get('focus_count')}, "
                        f"focus_time_ms={e.get('total_focus_time_ms')}, "
                        f"last_executed={when.isoformat() if when else None}"
                    ),
                    "last_write": when,
                    "source_ref": f"userassist:{e.get('name')}",
                }
            )
        return rows


    def _amcache(self, reg, hive: str) -> list[dict]:
        """Amcache.hve per-entry decoding (ADR-0041).

        Win10+: Root\\InventoryApplicationFile\\<fileKey> — named string
        values (LowerCaseLongPath, FileId = SHA-1, FileSize, LinkDate, ...).
        Win8: Root\\File\\<volumeGuid>\\<setGuid>\\<0xNN> — REG_BINARY
        0xCECE records: path UTF-16 from offset 6, SHA-1 at 0x208. Amcache is
        APPLICATION INSTALL/EXISTENCE evidence (with the SHA-1), not proof of
        execution — rows say so, and correlation signals treat them as such.
        """
        rows: list[dict] = []
        for prefix in (r"\Root\InventoryApplicationFile", r"\InventoryApplicationFile"):
            try:
                key = reg.get_key(prefix)
            except Exception:
                continue
            for sub in key.iter_subkeys():
                values = {}
                try:
                    for v in sub.iter_values(trim_values=False):
                        values[v.name] = v.value
                except Exception:
                    continue
                path = values.get("LowerCaseLongPath") or values.get("Name")
                if not path:
                    continue
                sha1 = values.get("FileId") or ""
                sha1 = "".join(c for c in str(sha1) if c in "0123456789abcdefABCDEF")[:40]
                size = values.get("FileSize")
                rows.append(
                    {
                        "entry_format": "win10_inventory",
                        "source_path": hive,
                        "path": str(path),
                        "file_name": values.get("Name"),
                        "sha1": sha1 or None,
                        "file_size": int(size) if isinstance(size, int) else None,
                        "link_time": _parse_iso(values.get("LinkDate")),
                        "compile_time": None,
                        "product_name": values.get("ProductName"),
                        "file_description": values.get("Description"),
                        "publisher": values.get("Publisher"),
                        "program_id": values.get("ProgramId"),
                        "volume_id": None,
                        "key_path": f"{prefix}\\{sub.name}",
                        "last_write": _wintime_to_dt(int(sub.header.last_modified)),
                        "note": "application inventory (existence + SHA-1), not proof of execution",
                    }
                )
            break
        # Win8 format: Root\File\<vol>\<set>\<hex> with 0xCECE binary records
        for prefix in (r"\Root\File", r"\File"):
            try:
                file_key = reg.get_key(prefix)
            except Exception:
                continue
            try:
                subs = list(file_key.iter_subkeys())
            except Exception:
                continue
            for vol in subs:
                try:
                    sets = list(vol.iter_subkeys())
                except Exception:
                    continue
                for set_key in sets:
                    try:
                        entries = list(set_key.iter_subkeys())
                    except Exception:
                        continue
                    for entry in entries:
                        try:
                            for v in entry.iter_values(trim_values=False):
                                data = _raw_bytes(v.value)
                                if data is None or len(data) < 0x21C:
                                    continue
                                if data[0:2] != b"\xce\xce":
                                    continue
                                raw = data[6:0x208]
                                while len(raw) >= 2 and raw[-2:] == b"\x00\x00":
                                    raw = raw[:-2]
                                name = raw.decode("utf-16-le", "replace")
                                rows.append(
                                    {
                                        "entry_format": "win8",
                                        "source_path": hive,
                                        "path": name,
                                        "file_name": name.rsplit("\\", 1)[-1] if name else None,
                                        "sha1": data[0x208:0x21C].hex(),
                                        "file_size": None,
                                        "link_time": None,
                                        "compile_time": None,
                                        "product_name": None,
                                        "file_description": None,
                                        "publisher": None,
                                        "program_id": None,
                                        "volume_id": vol.name,
                                        "key_path": (
                                            f"{prefix}\\{vol.name}\\{set_key.name}\\{entry.name}"
                                        ),
                                        "last_write": _wintime_to_dt(
                                            int(entry.header.last_modified)
                                        ),
                                        "note": "win8 CECE record: path + SHA-1",
                                    }
                                )
                                break
                        except Exception:
                            continue
            break
        return rows

    def _shellbags(self, reg, hive: str) -> list[dict]:
        """Shellbags decoding (ADR-0041): BagMRU numbered subkeys, each
        carrying one ShellItem; deeper numbered children extend the path.

        Proof that a folder was BROWSED (removable media, network shares,
        folders later deleted) — stronger than a directory entry, and the
        only trace once the folder is gone. Item layouts follow the
        published ShellItem format: 0x1F volume (drive letter / label),
        0x31/0x32 file-folder/file (name at 0x1E; time probed at 0x0E/0x10 —
        version tolerance, real-image validation pending), 0x74 network/URI.
        Unknown item types are reported as unknown, never guessed.
        """
        bases = [
            r"\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
            r"\Software\Microsoft\Windows\Shell\BagMRU",
        ]
        rows: list[dict] = []
        for base in bases:
            try:
                key = reg.get_key(base)
            except Exception:
                continue
            self._walk_bagmru(reg, key, base, "", hive, rows, depth=0)
            break
        return rows

    def _walk_bagmru(self, reg, key, key_path, prefix, hive, rows, depth):
        """Recursive BagMRU walk: numbered subkeys in numeric order; each
        child's ShellItem value (named after the subkey) extends the path."""
        if depth > 12 or len(rows) > 2000:
            return
        try:
            children = list(key.iter_subkeys())
        except Exception:
            return
        numbered = []
        for c in children:
            try:
                numbered.append((int(c.name), c))
            except ValueError:
                continue
        for _n, sub in sorted(numbered):
            item = None
            try:
                for v in sub.iter_values(trim_values=False):
                    data = _raw_bytes(v.value)
                    if data and len(data) >= 2 and v.name == sub.name:
                        item = data
                        break
            except Exception:
                item = None
            if item is None:
                continue
            decoded = _decode_shell_item(item)
            slot = (prefix + "\\" + decoded["name"]) if prefix else decoded["name"]
            rows.append(
                {
                    "source_path": hive,
                    "slot_path": slot,
                    "item_type": decoded["type"],
                    "item_name": decoded["name"],
                    "extension": decoded.get("extension"),
                    "mod_time": decoded.get("mod_time"),
                    "create_time": None,
                    "file_size": decoded.get("size"),
                    "internal_key": f"{key_path}\\{sub.name}",
                    "note": decoded.get("note"),
                }
            )
            self._walk_bagmru(
                reg, sub, f"{key_path}\\{sub.name}", slot, hive, rows, depth + 1
            )


def _value_repr(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex()[:512]
    return str(value)[:512]


def _maybe_str(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex()[:512]
    return str(value)[:512]


def _service_type_name(raw) -> str | None:
    if not isinstance(raw, int):
        return None
    bits = []
    if raw & 0x1:
        bits.append("kernel_driver" if raw & 0x8 else "fs_driver" if raw & 0x4 else "driver")
    if raw & 0x10:
        bits.append("own_process")
    if raw & 0x20:
        bits.append("share_process")
    return "|".join(bits) or f"0x{raw:x}"



def _parse_iso(text):
    if not text:
        return None
    from datetime import UTC, datetime

    try:
        dt = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _decode_shell_item(item: bytes) -> dict:
    """Decode one ShellItem (see DiskRegistry._shellbags for the layout
    notes). Unknown types and implausible fields are reported, never guessed."""
    itype = item[0]
    out = {"type": "unknown", "name": "", "note": None}
    if itype == 0x1F:
        flags = item[2] if len(item) > 2 else 0
        if flags & 0x02 and len(item) > 3:
            out = {"type": "volume", "name": chr(item[3]) + ":", "note": "drive letter"}
        elif flags & 0x01 and len(item) > 4:
            raw = item[3:]
            while len(raw) >= 2 and raw[-2:] == b"\x00\x00":
                raw = raw[:-2]
            out = {
                "type": "volume",
                "name": raw.decode("utf-16-le", "replace"),
                "note": "volume label",
            }
        else:
            out = {"type": "volume", "name": "volume", "note": "no label/letter"}
    elif itype in (0x31, 0x32):
        name = b""
        if len(item) > 0x1E:
            # the name field is NUL-terminated: strip the FINAL 2-byte NUL
            # (a mid-string split would eat the low byte of the last char)
            raw = item[0x1E:]
            while len(raw) >= 2 and raw[-2:] == b"\x00\x00":
                raw = raw[:-2]
            name = raw
        out = {
            "type": "folder" if itype == 0x31 else "file",
            "name": name.decode("utf-16-le", "replace"),
            "extension": None,
            "note": None,
        }
        # version tolerance: probe the FILETIME slot candidates and keep the
        # first plausible one (both 0x0E and 0x10 appear in the wild)
        for off in (0x10, 0x0E):
            if off + 8 <= len(item):
                when = _wintime_to_dt(int.from_bytes(item[off : off + 8], "little"))
                if when is not None and 1990 <= when.year <= 2040:
                    out["mod_time"] = when
                    break
        if itype == 0x32 and 0x1A + 4 <= len(item):
            size = int.from_bytes(item[0x1A:0x1E], "little")
            if 0 < size < 1 << 31:
                out["size"] = size
    elif itype == 0x74:
        flags = item[2] if len(item) > 2 else 0
        if flags & 0x02 and len(item) > 4:
            raw = item[3:]
            while len(raw) >= 2 and raw[-2:] == b"\x00\x00":
                raw = raw[:-2]
            out = {"type": "network", "name": raw.decode("utf-16-le", "replace"), "note": None}
        elif flags & 0x01 and len(item) > 3:
            end = item.find(b"\x00", 3)
            out = {
                "type": "network",
                "name": item[3 : end if end > 0 else len(item)].decode("latin-1", "replace"),
                "note": None,
            }
        else:
            out = {"type": "network", "name": "network location", "note": "no name"}
    elif itype == 0x71:
        out = {"type": "control_panel", "name": "Control Panel", "note": None}
    else:
        out["note"] = f"unknown shell item type 0x{itype:02x}"
    return out


def extract_hive_rows(blob, name, path, volume_offset, out_dir, RegistryHive, params=None):
    """Decode one hive (live OR historical — the caller supplies the bytes)
    into (registry_value rows, service_entry rows, bam_entry rows).

    The historical path (disk.vss reconstruction) reads hive content out of
    a snapshot view and passes the exact same provenance fields, so a row
    always says which hive file and which view it came from."""
    rows: list[dict] = []
    service_rows: list[dict] = []
    bam_rows: list[dict] = []
    hive_file = out_dir / (name.replace(".", "_") + ".hive")
    hive_file.write_bytes(blob)
    try:
        reg = RegistryHive(str(hive_file))
    except Exception:
        return rows, service_rows, bam_rows

    dr = DiskRegistry()
    amcache_rows: list[dict] = []
    shellbag_rows: list[dict] = []
    for kp in (params or {}).get("key_paths") or _FLAT_KEYS.get(name, []):
        rows.extend(dr._read_key_any_shape(reg, name, kp))
    for kp in _RECURSIVE_KEYS.get(name, []):
        rows.extend(dr._walk_key_any_shape(reg, name, kp, depth=3, budget=2000))
    if name == "SYSTEM":
        rows.extend(dr._control_set_keys(reg, name))
    if name == "NTUSER.DAT":
        rows.extend(dr._userassist(reg, name))
        shellbag_rows.extend(dr._shellbags(reg, name))
    if name == "UsrClass.dat":
        shellbag_rows.extend(dr._shellbags(reg, name))
    if name == "Amcache.hve":
        amcache_rows.extend(dr._amcache(reg, name))
    if name == "SYSTEM":
        for _base, srows in dr._services(reg, name):
            service_rows.extend(srows)
        rows.extend(dr._shimcache(reg, name))
        bam_rows.extend(dr._bam(reg, name))
    return rows, service_rows, bam_rows, amcache_rows, shellbag_rows
