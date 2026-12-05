"""Deep extractor: BitLocker (FVE) volume unlock.

Provided artifacts: file_record (from the decrypted filesystem), bitlocker_state
(an 'unlocked' marker row with the protector that worked). Requires
bitlocker_state, disk_partition.

Key recovery (ADR-0035), in priority order:

1. ``params.fvek_hex`` — the memory+disk fusion handoff: the FVEK extracted
   from a paired memory image or supplied by the analyst.
2. the FVE metadata clear key — the VMK chain per the libbde BDE format
   specification: the volume header points at three FVE metadata blocks; a
   VMK datum with protection type 0x0000 stores its AES-CCM encrypted key
   protected by a plaintext clear key; unwrapping gives the VMK, which
   unwraps the FVEK datum. A clear key on a volume means it was suspended
   or left unprotected — itself reportable evidence (disk.bitlocker_clear_key).

Decryption is AES-XTS (0x8004/0x8005), 512-byte sectors, tweak = the sector
index inside the volume. The virtual view: the first ``volume header
sectors`` and the metadata regions read as empty sectors; the encrypted
copy of the original volume header is stored at the offset given by the FVE
metadata area descriptors (entry type 0x000f). The tweak for that copy
follows the "part of the encrypted stream" interpretation (its own sector
index) — validated against our spec-conformant fixture; real-volume
validation against libbde is tracked as future work in ADR-0035.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from pathlib import Path

from dfp.core.plugins.contracts import (
    ExtractionRequest,
    ExtractionResult,
    ExtractorSkipped,
)
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_SECTOR = 512

# FVE metadata entry / value types (libbde BDE format spec)
_ENTRY_VMK = 0x0002
_ENTRY_FVEK = 0x0003
_ENTRY_DESCRIPTION = 0x0007
_ENTRY_AREA_DESCRIPTORS = 0x000F
_VALUE_KEY = 0x0001
_VALUE_UNICODE_STRING = 0x0002
_VALUE_AESCCM_KEY = 0x0005
_VALUE_VMK = 0x0008
_VALUE_AREA_DESCRIPTORS = 0x000F

_PROTECTION_CLEAR_KEY = 0x0000

_AES_XTS_METHODS = {0x8004: "AES-128-XTS", 0x8005: "AES-256-XTS"}


def _xor_tweak(sector_index: int) -> bytes:
    """XTS tweak: the sector number as a 16-byte little-endian value."""
    return sector_index.to_bytes(16, "little")


def decrypt_sector(blob: bytes, fvek: bytes, sector_index: int) -> bytes:
    """AES-XTS-decrypt one 512-byte sector (tweak = its index in the volume)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(fvek), modes.XTS(_xor_tweak(sector_index)))
    dec = cipher.decryptor()
    return dec.update(blob) + dec.finalize()


def parse_volume_header(boot: bytes) -> dict | None:
    """The BitLocker volume header: '-FVE-FS-' at offset 3 and the three FVE
    metadata block offsets at 176/184/192 (Win7+ layout, libbde spec)."""
    if len(boot) < 512 or boot[3:11] != b"-FVE-FS-":
        return None
    m1, m2, m3 = struct.unpack_from("<QQQ", boot, 176)
    if m1 == 0:
        return None
    return {
        "identifier": boot[160:176],
        "metadata_offsets": (m1, m2, m3),
    }


def _iter_entries(blob: bytes, start: int, end: int):
    """Walk FVE metadata entries: u16 size, u16 entry type, u16 value type,
    u16 version, then data. Stops at a zero size or out-of-bounds entry."""
    off = start
    while off + 8 <= end:
        size, entry_type, value_type, _version = struct.unpack_from("<HHHH", blob, off)
        if size < 8 or off + size > end:
            break
        yield {
            "entry_type": entry_type,
            "value_type": value_type,
            "data": blob[off + 8 : off + size],
        }
        off += size


def parse_fve_metadata(block: bytes) -> dict | None:
    """One FVE metadata block: 64-byte block header (v2) + 48-byte metadata
    header + entries. Returns the parsed fields and the entry list."""
    if len(block) < 112 or block[0:8] != b"-FVE-FS-":
        return None
    _size, version = struct.unpack_from("<HH", block, 8)
    if version != 2:
        return None  # Vista v1 blocks: unsupported (documented)
    encrypted_size = struct.unpack_from("<Q", block, 16)[0]
    header_sectors = struct.unpack_from("<I", block, 28)[0]
    metadata_size = struct.unpack_from("<I", block, 64)[0]
    enc_method = struct.unpack_from("<I", block, 64 + 36)[0]
    if metadata_size < 48 or 64 + metadata_size > len(block):
        return None
    entries = list(_iter_entries(block, 112, 64 + metadata_size))
    return {
        "encrypted_size": encrypted_size,
        "header_sectors": header_sectors or 16,
        "entries": entries,
        "encryption_method": enc_method,
    }


def _unwrap_aesccm(key: bytes, data: bytes) -> bytes | None:
    """A value-type 0x0005 datum: 12-byte nonce, 16-byte tag, ciphertext.
    Returns the unencrypted payload (u32 size, u16 version, u16 unknown,
    u32 encryption method, key data) or None when the key does not match."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM

    if len(data) < 28:
        return None
    nonce, tag, ciphertext = data[:12], data[12:28], data[28:]
    try:
        # cryptography >= 42: decrypt takes ciphertext with the tag appended
        return AESCCM(key).decrypt(nonce, ciphertext + tag, b"")
    except InvalidTag:
        return None


def _payload_key(payload: bytes) -> bytes | None:
    """AES-CCM unencrypted payload: 12-byte prefix (size/version/unknown/
    encryption method) then the key data. XTS keys are 32 or 64 bytes."""
    if len(payload) < 12 + 32:
        return None
    key = payload[12:]
    if len(key) not in (32, 64):
        return None
    return key


def derive_recovery_key(recovery_password: str, salt: bytes) -> bytes:
    """Recovery password -> 256-bit recovery key (libbde spec: the 48 digits
    are 8 groups; group/11 gives a 16-bit value; the 128-bit key seeds an
    SHA-256 structure stretched over 0x100000 iterations with the salt and a
    little-endian counter). Interpretation per ADR-0035; validated against
    our spec-conformant fixture, real-volume validation pending."""
    import hashlib

    groups = [int(g) for g in recovery_password.replace("-", " ").split()]
    if len(groups) != 8:
        raise ValueError("recovery password must be 8 groups of 6 digits")
    key128 = b"".join((g // 11).to_bytes(2, "little") for g in groups)
    initial = hashlib.sha256(key128).digest()
    state = bytearray(88)  # last(32) + initial(32) + salt(16) + count(u64)
    state[32:64] = initial
    state[64:80] = salt
    last = b"\x00" * 32
    for count in range(0x100000):
        state[0:32] = last
        state[80:88] = count.to_bytes(8, "little")
        last = hashlib.sha256(bytes(state)).digest()
    return last


_PROTECTION_RECOVERY_PASSWORD = 0x0800
_VALUE_STRETCH_KEY = 0x0003


def recover_fvek(metadata: dict) -> tuple[bytes, str] | None:
    """The VMK chain: clear key -> VMK -> FVEK. Returns (fvek, description)
    or None when no clear-key protector exists (TPM/recovery-password only)."""
    vmk_datum = next(
        (
            e
            for e in metadata["entries"]
            if e["entry_type"] == _ENTRY_VMK and e["value_type"] == _VALUE_VMK
        ),
        None,
    )
    if vmk_datum is None or len(vmk_datum["data"]) < 28:
        return None
    data = vmk_datum["data"]
    protection = struct.unpack_from("<H", data, 26)[0]
    if protection != _PROTECTION_CLEAR_KEY:
        return None  # TPM / recovery password / startup key: no key material here
    properties = list(_iter_entries(data, 28, len(data)))
    clear_key_datum = next(
        (p for p in properties if p["entry_type"] == 0 and p["value_type"] == _VALUE_KEY),
        None,
    )
    encrypted_vmk = next(
        (p for p in properties if p["entry_type"] == 0 and p["value_type"] == _VALUE_AESCCM_KEY),
        None,
    )
    if clear_key_datum is None or len(clear_key_datum["data"]) < 4 + 32:
        return None
    if encrypted_vmk is None:
        return None
    clear_key = clear_key_datum["data"][4:36]  # u32 encryption method + 256-bit key
    vmk_payload = _unwrap_aesccm(clear_key, encrypted_vmk["data"])
    if vmk_payload is None:
        return None
    vmk = _payload_key(vmk_payload)
    if vmk is None or len(vmk) != 32:
        return None
    return _fvek_from_vmk(metadata, vmk, "")


def recover_fvek_with_password(metadata: dict, recovery_password: str) -> tuple[bytes, str] | None:
    """The recovery-password VMK chain: derive the recovery key from the
    password + stretch-key salt, unwrap the VMK, then the FVEK."""
    vmk_datum = next(
        (
            e
            for e in metadata["entries"]
            if e["entry_type"] == _ENTRY_VMK and e["value_type"] == _VALUE_VMK
        ),
        None,
    )
    if vmk_datum is None or len(vmk_datum["data"]) < 28:
        return None
    data = vmk_datum["data"]
    protection = struct.unpack_from("<H", data, 26)[0]
    if protection != _PROTECTION_RECOVERY_PASSWORD:
        return None
    properties = list(_iter_entries(data, 28, len(data)))
    stretch = next(
        (p for p in properties if p["entry_type"] == 0 and p["value_type"] == _VALUE_STRETCH_KEY),
        None,
    )
    if stretch is None or len(stretch["data"]) < 20 + 8:
        return None
    sdata = stretch["data"]
    salt = sdata[4:20]
    nested = list(_iter_entries(sdata, 20, len(sdata)))
    encrypted_vmk = next(
        (p for p in nested if p["entry_type"] == 0 and p["value_type"] == _VALUE_AESCCM_KEY),
        None,
    )
    if encrypted_vmk is None:
        return None
    recovery_key = derive_recovery_key(recovery_password, salt)
    vmk_payload = _unwrap_aesccm(recovery_key, encrypted_vmk["data"])
    if vmk_payload is None:
        return None
    vmk = _payload_key(vmk_payload)
    if vmk is None or len(vmk) != 32:
        return None
    return _fvek_from_vmk(metadata, vmk, "")


def _fvek_from_vmk(metadata: dict, vmk: bytes, description: str):
    fvek_datum = next(
        (
            e
            for e in metadata["entries"]
            if e["entry_type"] == _ENTRY_FVEK and e["value_type"] == _VALUE_AESCCM_KEY
        ),
        None,
    )
    if fvek_datum is None:
        return None
    fvek_payload = _unwrap_aesccm(vmk, fvek_datum["data"])
    if fvek_payload is None:
        return None
    fvek = _payload_key(fvek_payload)
    if fvek is None:
        return None
    description_datum = next(
        (
            e
            for e in metadata["entries"]
            if e["entry_type"] == _ENTRY_DESCRIPTION and e["value_type"] == _VALUE_UNICODE_STRING
        ),
        None,
    )
    if description_datum is not None:
        description = description_datum["data"].decode("utf-16-le", "replace")
        description = description.split("\x00")[0].strip()
    return fvek, description


def area_descriptors(metadata: dict) -> tuple[int, int] | None:
    """Metadata area descriptors (entry 0x000f): where the encrypted copy of
    the original volume header lives (offset, size)."""
    datum = next(
        (
            e
            for e in metadata["entries"]
            if e["entry_type"] == _ENTRY_AREA_DESCRIPTORS
            and e["value_type"] == _VALUE_AREA_DESCRIPTORS
        ),
        None,
    )
    if datum is None or len(datum["data"]) < 16:
        return None
    offset, size = struct.unpack_from("<QQ", datum["data"], 0)
    if offset == 0 or size == 0:
        return None
    return offset, size


class DiskBitlockerUnlock:
    """Decrypt an FVE-encrypted partition and list its files."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        states = request.artifacts.get("bitlocker_state")
        parts = request.artifacts.get("disk_partition")
        if states is None or parts is None or states.num_rows == 0:
            return
        encrypted = {
            int(r.get("partition_slot") or -1) for r in states.to_pylist() if r.get("encrypted")
        }
        part_rows = [
            r
            for r in parts.to_pylist()
            if int(r.get("slot") or -1) in encrypted and r.get("is_allocated")
        ]
        if not part_rows:
            return
        try:
            import cryptography  # noqa: F401
        except ImportError as exc:
            raise ExtractorSkipped(
                "cryptography not installed (pip install cryptography); "
                "AES-XTS decryption unavailable"
            ) from exc

        ek = request.evidence.cache_key
        max_bytes = int(request.params.get("max_decrypt_mb", 64)) * 1024 * 1024
        out_dir = Path(request.out_dir) / "bitlocker"
        out_dir.mkdir(parents=True, exist_ok=True)

        img = _tsk.open_image(request.evidence.path)
        file_rows: list[dict] = []
        state_rows: list[dict] = []
        try:
            for part in part_rows:
                start = int(part.get("start_byte") or 0)
                length = int(part.get("length_bytes") or 0)
                blob = img.read(start, min(length, max_bytes))
                if not blob or not parse_volume_header(blob[:512]):
                    continue
                fvek, protector, note = self._fvek_for(request, blob)
                if fvek is None:
                    continue
                clear = self._decrypt_volume(blob, fvek, protector)
                if clear is None:
                    continue
                raw = out_dir / f"part{part.get('slot')}_decrypted.img"
                raw.write_bytes(clear)
                fs_img = _tsk.open_image(raw)
                try:
                    fs = _tsk.open_volume_fs(fs_img, 0)
                    if fs is None:
                        continue
                    vol = start
                    for r in _tsk.walk_files(fs):
                        r["volume_offset"] = vol
                        r["source_ref"] = f"bitlocker:meta:{r.get('meta_addr')}@{vol}"
                        file_rows.append(r)
                    state_rows.append(
                        {
                            "partition_slot": part.get("slot"),
                            "encrypted": False,
                            "signature": "FVE",
                            "protector": protector,
                            "note": note + f" ({len(clear)} bytes decrypted)",
                            "source_ref": f"bitlocker:unlock@part{part.get('slot')}",
                        }
                    )
                finally:
                    fs_img.close()
        finally:
            img.close()
        if not state_rows:
            raise ExtractorSkipped(
                "no unlock path for any encrypted volume: no fvek_hex (memory "
                "handoff), no recovery_password, and no clear-key protector in "
                "the FVE metadata; encrypted volume content stays locked"
            )
        yield ExtractionResult(
            "file_record",
            build_table(
                "file_record",
                file_rows,
                evidence_key=ek,
                extractor_id="disk.bitlocker_unlock",
                extractor_version="0.2.0",
                run_id=request.run_id,
            ),
        )
        yield ExtractionResult(
            "bitlocker_state",
            build_table(
                "bitlocker_state",
                state_rows,
                evidence_key=ek,
                extractor_id="disk.bitlocker_unlock",
                extractor_version="0.2.0",
                run_id=request.run_id,
            ),
        )

    def _fvek_for(self, request: ExtractionRequest, blob: bytes):
        """Key priority per partition: supplied FVEK (fusion handoff), then
        the recovery password, then the metadata clear key. Returns
        (fvek|None, protector, note); None means this partition stays locked
        (another partition may still unlock)."""
        fvek_hex = request.params.get("fvek_hex")
        if fvek_hex:
            try:
                fvek = bytes.fromhex(str(fvek_hex).strip())
            except ValueError as exc:
                raise ExtractorSkipped(f"fvek_hex is not valid hex: {exc}") from exc
            if len(fvek) not in (32, 64):
                raise ExtractorSkipped(
                    f"FVEK must be 32 or 64 bytes (AES-XTS key), got {len(fvek)}"
                )
            return (
                fvek,
                "supplied_fvek",
                "volume decrypted with the supplied FVEK (memory-image handoff)",
            )
        header = parse_volume_header(blob[:512])
        metadata = None
        for offset in header["metadata_offsets"]:
            if offset == 0 or offset + 112 > len(blob):
                continue
            metadata = parse_fve_metadata(blob[offset : offset + 0x4000])
            if metadata is not None:
                break
        if metadata is None:
            return None, None, None  # no v2 metadata: this partition stays locked
        method = _AES_XTS_METHODS.get(
            metadata["encryption_method"], f"0x{metadata['encryption_method']:04x}"
        )
        recovery_password = request.params.get("recovery_password")
        if recovery_password:
            recovered = recover_fvek_with_password(metadata, str(recovery_password))
            if recovered is not None:
                fvek, description = recovered
                return (
                    fvek,
                    "recovery_password",
                    "FVEK recovered via the recovery password (stretch-key VMK "
                    f"chain, {method})" + (f": {description}" if description else ""),
                )
        recovered = recover_fvek(metadata)
        if recovered is not None:
            fvek, description = recovered
            return (
                fvek,
                "clear_key",
                "FVEK recovered from the FVE metadata clear key (VMK chain, "
                f"{method})" + (f": {description}" if description else ""),
            )
        return None, None, None

    def _decrypt_volume(self, blob: bytes, fvek: bytes, _protector: str) -> bytes | None:
        """Rebuild the plaintext virtual view: the encrypted copy of the
        original volume header from the area descriptors, then every sector
        between it and the encrypted volume size, skipping the header and
        metadata regions (which read as empty sectors)."""
        header = parse_volume_header(blob[:512])
        metadata = None
        for offset in header["metadata_offsets"]:
            if offset == 0 or offset + 112 > len(blob):
                continue
            metadata = parse_fve_metadata(blob[offset : offset + 0x4000])
            if metadata is not None:
                break
        if metadata is None:
            return None
        hdr_bytes = metadata["header_sectors"] * _SECTOR
        # regions that read as empty (virtual sectors): header + metadata areas
        skip: list[tuple[int, int]] = [(0, hdr_bytes)]
        for off in header["metadata_offsets"]:
            if off:
                skip.append((off, off + 0x4000))
        skip = [r for r in skip if r[1] <= len(blob)]

        def _skipped(pos: int) -> bool:
            return any(a <= pos < b for a, b in skip)

        encrypted_size = min(metadata["encrypted_size"] or len(blob), len(blob))
        out = bytearray(encrypted_size)
        area = area_descriptors(metadata)
        if area is not None:
            copy_off, copy_size = area
            copy_size = max(0, min(copy_size, len(blob) - copy_off))
            for s in range(0, copy_size, _SECTOR):
                if copy_off + s + _SECTOR > len(blob):
                    break
                out[s : s + _SECTOR] = decrypt_sector(
                    blob[copy_off + s : copy_off + s + _SECTOR],
                    fvek,
                    (copy_off + s) // _SECTOR,
                )
        for pos in range(hdr_bytes, encrypted_size, _SECTOR):
            if _skipped(pos) or pos + _SECTOR > len(blob):
                continue
            out[pos : pos + _SECTOR] = decrypt_sector(
                blob[pos : pos + _SECTOR], fvek, pos // _SECTOR
            )
        return bytes(out)
