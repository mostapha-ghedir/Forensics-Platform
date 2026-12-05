"""LZXPRESS Huffman compression (MS-XCA LZ77+Huffman).

The decompressor implements the [MS-XCA] section 2.2.4 "Processing"
pseudocode EXACTLY:

  * a 256-byte table holds 4-bit code lengths for the 512 symbols (even
    symbols in the low nibble, odd in the high nibble)
  * the canonical decoding table has 2^15 entries: a symbol with bit length
    X owns 2^(15-X) entries; symbols sorted by (bit length, value) must
    fill the table exactly
  * the bitstream is consumed MSB-first from a 32-bit register refilled by
    16-bit little-endian reads whenever ExtraBits goes negative (extended
    match lengths read bytes/u16s out of band, advancing the position)
  * symbols 0-255 are literals; 256 is the terminator (valid only when the
    input is exhausted and the expected size was produced); 257-511 encode
    matches: MatchLength = (symbol mod 16) + 3 (15 extends to a byte, 255
    to a u16), MatchOffsetBitLength = symbol // 16; the offset bits follow:
    offset = raw + (1 << bits)
  * matches copy 1 byte at a time (length may exceed offset)

The compressor exists for fixture round-trips and emits a VALID stream
(canonical Huffman from measured frequencies, literals + greedy matches).
It only uses the direct match-length form (3-17 bytes), so the
extended-length branches of the decompressor are implemented for real
Windows data but not exercised by the round-trip — the byte-form
interpretation (byte + 15 + 3) follows the widely used reading of the
spec, the u16 form follows the literal spec text (u16 + 3, u16 >= 15).

Windows Prefetch/SuperFetch "MAM" files wrap the stream: 'MAM' magic +
algorithm nibble (4 = XPRESS Huffman) + CRC flag nibble, u32 decompressed
size, optional CRC32 — see decompress_mam.
"""

from __future__ import annotations

import heapq
import struct
import zlib

_MAM_MAGIC = 0x004D414D  # "MAM\0"
_ALGO_XPRESS_HUFFMAN = 4
_TABLE_BITS = 15


def build_decoding_table(header: bytes) -> list[int] | None:
    """The canonical 2^15-entry decoding table per the MS-XCA pseudocode.
    Returns None when the table is incomplete/oversubscribed (invalid)."""
    lengths = []
    for i in range(256):
        lengths.append(header[i] & 0x0F)
        lengths.append((header[i] >> 4) & 0x0F)
    table: list[int] = []
    for bit_length in range(1, _TABLE_BITS + 1):
        for symbol in range(512):
            if lengths[symbol] == bit_length:
                table.extend([symbol] * (1 << (_TABLE_BITS - bit_length)))
    return table if len(table) == (1 << _TABLE_BITS) else None


def decompress(src: bytes, expected_size: int | None = None) -> bytes:
    """Decompress an MS-XCA LZ77+Huffman stream (table + bitstream)."""
    if len(src) < 258:
        raise ValueError("stream too short for the Huffman table")
    table = build_decoding_table(src[:256])
    if table is None:
        raise ValueError("invalid Huffman table (incomplete or oversubscribed)")
    lengths = [
        src[i // 2] & 0x0F if i % 2 == 0 else (src[i // 2] >> 4) & 0x0F for i in range(512)
    ]
    out = bytearray()
    pos = 256

    def read16() -> int:
        nonlocal pos
        if pos + 2 > len(src):
            return 0
        value = struct.unpack_from("<H", src, pos)[0]
        pos += 2
        return value

    def read_byte() -> int:
        nonlocal pos
        if pos >= len(src):
            return 0
        value = src[pos]
        pos += 1
        return value

    next_bits = (read16() << 16) | read16()
    extra_bits = 16
    while True:
        symbol = table[(next_bits >> 17) & 0x7FFF]
        bit_length = lengths[symbol]
        if bit_length == 0:
            raise ValueError("zero-length Huffman symbol in stream")
        next_bits = (next_bits << bit_length) & 0xFFFFFFFF
        extra_bits -= bit_length
        if extra_bits < 0:
            next_bits |= read16() << (-extra_bits)
            extra_bits += 16
        if symbol < 256:
            out.append(symbol)
        elif symbol == 256:
            if pos >= len(src) and (expected_size is None or len(out) >= expected_size):
                return bytes(out)
            raise ValueError("terminator with input/size conditions unmet")
        else:
            symbol -= 256
            match_length = symbol & 0x0F
            offset_bits = symbol >> 4
            if offset_bits > 15:
                raise ValueError("invalid match offset bit length")
            if match_length == 15:
                match_length = read_byte()
                if match_length == 255:
                    match_length = struct.unpack("<H", struct.pack("<H", read16()))[0]
                    if match_length < 15:
                        raise ValueError("invalid extended match length")
                    match_length += 3
                else:
                    # byte-extended length (widely used reading of the spec)
                    match_length += 15 + 3
            else:
                match_length += 3
            match_offset = (next_bits >> (32 - offset_bits)) + (1 << offset_bits)
            next_bits = (next_bits << offset_bits) & 0xFFFFFFFF
            extra_bits -= offset_bits
            if extra_bits < 0:
                next_bits |= read16() << (-extra_bits)
                extra_bits += 16
            if match_offset > len(out):
                raise ValueError("match offset before start of output")
            for _ in range(match_length):
                out.append(out[len(out) - match_offset])
                if expected_size is not None and len(out) >= expected_size:
                    break
        if expected_size is not None and len(out) >= expected_size:
            return bytes(out)


def decompress_mam(src: bytes) -> bytes:
    """Windows Prefetch/SuperFetch MAM container: signature dword ('MAM\0'
    with the algorithm in bits 24-27 and the CRC flag in bits 28-31), u32
    decompressed size, optional CRC32 (when the flag is set), then the
    XPRESS Huffman stream. The CRC covers the 8-byte header with the CRC
    field zeroed plus the compressed stream."""
    if len(src) < 12:
        raise ValueError("MAM stream too short")
    signature, size = struct.unpack_from("<II", src, 0)
    if (signature & 0x00FFFFFF) != _MAM_MAGIC:
        raise ValueError("not a MAM stream (magic missing)")
    algorithm = (signature >> 24) & 0x0F
    if algorithm != _ALGO_XPRESS_HUFFMAN:
        raise ValueError(f"unsupported MAM algorithm 0x{algorithm:x}")
    if size == 0:
        return b""
    has_crc = bool((signature >> 28) & 0x0F)
    offset = 8
    if has_crc:
        expected = struct.unpack_from("<I", src, 8)[0]
        actual = zlib.crc32(src[:8] + src[12:]) & 0xFFFFFFFF
        if actual != expected:
            raise ValueError(f"MAM CRC mismatch ({actual:08x} != {expected:08x})")
        offset = 12
    return decompress(src[offset:], size)


# ---------------------------------------------------------------------------
# compressor (fixture round-trips only; see the module docstring)
# ---------------------------------------------------------------------------


def _canonical_codes(freq: list[int]) -> tuple[list[int], list[int]]:
    """Canonical codes (MS-XCA section 2.1.4.2) from measured frequencies."""


    heap = [(freq[s], s, (s,)) for s in range(512) if freq[s] > 0]
    heapq.heapify(heap)
    lengths = [0] * 512
    if not heap:
        raise ValueError("no symbols to encode")
    if len(heap) == 1:
        for s in heap[0][2]:
            lengths[s] = 1
    else:
        while len(heap) > 1:
            f1, _s1, syms1 = heapq.heappop(heap)
            f2, _s2, syms2 = heapq.heappop(heap)
            for s in syms1 + syms2:
                lengths[s] += 1
            heapq.heappush(heap, (f1 + f2, min(syms1 + syms2), syms1 + syms2))
    if max(lengths) > _TABLE_BITS:
        raise ValueError("Huffman length exceeds 15 bits")
    codes = [0] * 512
    code = 0
    prev_len = 0
    for symbol in sorted(
        (s for s in range(512) if lengths[s]), key=lambda s: (lengths[s], s)
    ):
        code <<= lengths[symbol] - prev_len
        codes[symbol] = code
        code += 1
        prev_len = lengths[symbol]
    if code > (1 << prev_len):
        raise ValueError("oversubscribed Huffman code space")
    return codes, lengths


class _BitWriter:
    """MS-XCA bit output: codes written MSB-first into 16-bit LE words."""

    def __init__(self) -> None:
        self.words: bytearray = bytearray()
        self.bits = 0
        self.count = 0

    def write(self, value: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            self.bits = (self.bits << 1) | ((value >> i) & 1)
            self.count += 1
            if self.count == 16:
                self.words.extend(struct.pack("<H", self.bits & 0xFFFF))
                self.bits = 0
                self.count = 0

    def finish(self) -> bytes:
        while self.count:
            self.write(0, 1)
        return bytes(self.words)


def compress(data: bytes) -> bytes:
    """A VALID MS-XCA LZ77+Huffman stream: greedy LZ77 matches (offset
    <= 15 bits, direct lengths 3-17 only) + literals, canonical Huffman
    codes from the measured frequencies, terminated by symbol 256."""
    freq = [0] * 512
    tokens: list[tuple] = []
    i = 0
    n = len(data)
    while i < n:
        best_len = 0
        best_off = 0
        for off in range(1, min(1 << 15, i) + 1):
            length = 0
            while i + length < n and length < 17 and data[i - off + length] == data[i + length]:
                length += 1
            if length > best_len:
                best_len = length
                best_off = off
                if best_len >= 17:
                    break
        # symbol 256 + (0 << 4) + 0 IS the terminator: a 3-byte, offset-1
        # match is unencodable (offset_bits=0, length field 0) — emit literals
        if best_len >= 3 and not (best_off == 1 and best_len == 3):
            offset_bits = best_off.bit_length() - 1  # offset in [1<<b, 2^(b+1))
            tokens.append((best_len, best_off, offset_bits))
            freq[256 + (offset_bits << 4) + (best_len - 3)] += 1
            i += best_len
        else:
            tokens.append((data[i],))
            freq[data[i]] += 1
            i += 1
    freq[256] += 1  # terminator
    codes, lengths = _canonical_codes(freq)
    header = bytearray(256)
    for symbol in range(512):
        if lengths[symbol]:
            if symbol % 2 == 0:
                header[symbol // 2] |= lengths[symbol]
            else:
                header[symbol // 2] |= lengths[symbol] << 4
    writer = _BitWriter()
    for token in tokens:
        if len(token) == 1:
            writer.write(codes[token[0]], lengths[token[0]])
        else:
            best_len, best_off, offset_bits = token
            symbol = 256 + (offset_bits << 4) + (best_len - 3)
            writer.write(codes[symbol], lengths[symbol])
            writer.write(best_off - (1 << offset_bits), offset_bits)
    writer.write(codes[256], lengths[256])
    return bytes(header) + writer.finish()


def compress_mam(data: bytes, *, with_crc: bool = True) -> bytes:
    """Wrap a stream in the MAM container (magic + algorithm + CRC flag,
    decompressed size, CRC32, XPRESS Huffman stream)."""
    signature = _MAM_MAGIC | (_ALGO_XPRESS_HUFFMAN << 24)
    if with_crc:
        signature |= 1 << 28
    header = struct.pack("<II", signature, len(data)) + b"\x00\x00\x00\x00"
    stream = compress(data)
    if not with_crc:
        return header[:8] + stream
    crc = zlib.crc32(header[:8] + stream) & 0xFFFFFFFF
    return header[:8] + struct.pack("<I", crc) + stream
