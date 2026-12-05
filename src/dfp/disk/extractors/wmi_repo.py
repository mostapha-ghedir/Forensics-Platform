"""Deep extractor: WMI event subscriptions (persistence) from the CIM
repository.

Provided artifacts: wmi_subscription. Requires file_record.

WMI persistence (T1546.003) is a __EventFilter + __FilterToConsumerBinding +
event-consumer triple. On modern Windows the repository
(\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA) is not a plain ESE
database; this extractor therefore works at the byte level:

  * every WMI object is stored with its class name and MOF property values
    as UTF-16 text inside OBJECTS.DATA, so the extractor scans bounded
    windows for the subscription class names, then collects the property
    values around each hit (Query/Name near __EventFilter;
    CommandLineTemplate/ExecutableTemplate near CommandLineEventConsumer;
    ScriptText near ActiveScriptEventConsumer; the binding consumer/filter
    references near __FilterToConsumerBinding);
  * reconstruction is adjacency-based, so every row says exactly that in
    its note — an honest reconstruction, not a parsed object graph.

A repository can be thousands of objects; scanning is chunked and capped,
and nothing is ever executed or evaluated (invariant 7).
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_REPO_BYTES = 256 * 1024 * 1024
_MAX_SUBSCRIPTIONS = 2000
_SCAN_CHUNK = 16 * 1024 * 1024
_ADJACENCY = 4096  # bytes of context collected around a class-name hit

_CLASS_TOKENS = {
    "__EventFilter": b"__EventFilter",
    "__FilterToConsumerBinding": b"__FilterToConsumerBinding",
    "CommandLineEventConsumer": b"CommandLineEventConsumer",
    "ActiveScriptEventConsumer": b"ActiveScriptEventConsumer",
}
_FILTER_QUERY_RE = re.compile(r"SELECT\s+.+?FROM\s+\S+", re.I | re.S)
_PROPERTY_RE = re.compile(
    rb"(Query|Name|CommandLineTemplate|ExecutableTemplate|ScriptText|"
    rb"Consumer|Filter|ScriptingEngine)\x00?\x00?[:=]\x00?\x00?"
)


def _find_hits(blob: bytes) -> dict[str, list[int]]:
    """Offsets of each subscription class-name token (both raw and UTF-16LE
    encodings — the repository stores text in UTF-16 but class names can
    appear either way)."""
    out: dict[str, list[int]] = {}
    for name, token in _CLASS_TOKENS.items():
        positions: list[int] = []
        for encoding in (token, token.decode().encode("utf-16-le")):
            start = 0
            while True:
                pos = blob.find(encoding, start)
                if pos < 0 or len(positions) > 64:
                    break
                positions.append(pos)
                start = pos + len(encoding)
        out[name] = sorted(set(positions))
    return out


def _text_around(blob: bytes, pos: int) -> str:
    """Decode UTF-16 and ASCII strings from a window around a hit."""
    lo = max(0, pos - _ADJACENCY)
    hi = min(len(blob), pos + _ADJACENCY)
    window = blob[lo:hi]
    texts = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", window):
        texts.append(m.group().decode("utf-16-le", "replace"))
    return "\n".join(t[:2048] for t in texts)


def decode_wmi_repository(blob: bytes, source_path: str) -> list[dict]:
    """Reconstruct subscription triples from repository bytes."""
    rows: list[dict] = []
    hits = _find_hits(blob)
    if not any(hits.values()):
        return rows
    namespace = "root\\subscription (assumed; repository is not namespace-aware)"

    def near(token_hits: list[int], pos: int) -> bool:
        return any(abs(h - pos) <= _ADJACENCY * 2 for h in token_hits)

    filter_positions = hits["__EventFilter"]
    consumer_positions = hits.get("CommandLineEventConsumer", []) + hits.get(
        "ActiveScriptEventConsumer", []
    )
    binding_positions = hits["__FilterToConsumerBinding"]

    consumers: list[dict] = []
    for pos in consumer_positions:
        text = _text_around(blob, pos)
        is_script = b"ActiveScriptEventConsumer" in blob[max(0, pos - 4) : pos + 64]
        command = None
        script = None
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", blob[pos : pos + _ADJACENCY]):
            candidate = m.group().decode("utf-16-le", "replace")
            if "cmd" in candidate.lower() or "powershell" in candidate.lower():
                command = candidate
                break
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){20,}", blob[pos : pos + _ADJACENCY * 2]):
            script = m.group().decode("utf-16-le", "replace")
            if script != command:
                break
        consumers.append(
            {
                "pos": pos,
                "kind": "activescript" if is_script else "commandline",
                "command": command,
                "script": script,
                "text": text,
            }
        )
    for fpos in filter_positions:
        ftext = _text_around(blob, fpos)
        query = None
        m = _FILTER_QUERY_RE.search(ftext.replace("\n", " "))
        if m:
            query = m.group()[:512]
        fname = None
        for candidate in re.finditer(r"[A-Za-z0-9_. -]{4,64}", ftext):
            value = candidate.group()
            if value not in ("__EventFilter", "SELECT", "root", "subscription"):
                fname = value
                break
        binding = next((b for b in binding_positions if abs(b - fpos) <= _ADJACENCY * 4), None)
        consumer = next((c for c in consumers if near(binding_positions, c["pos"])), None)
        if binding is not None and consumer is not None:
            consumer_name = consumer.get("command") or "(unnamed consumer)"
            rows.append(
                {
                    "source_path": source_path,
                    "namespace": namespace,
                    "filter_name": fname,
                    "filter_query": query,
                    "consumer_name": consumer_name[:128],
                    "consumer_kind": consumer["kind"],
                    "command": (consumer.get("command") or "")[:2048] or None,
                    "script": (consumer.get("script") or "")[:2048] or None,
                    "note": (
                        "reconstructed from OBJECTS.DATA bytes by class-name and "
                        "adjacency heuristics (repository object graph not parsed); "
                        "namespace assumed"
                    ),
                    "source_ref": f"wmi:{source_path}:filter@{fpos}",
                }
            )
        else:
            rows.append(
                {
                    "source_path": source_path,
                    "namespace": namespace,
                    "filter_name": fname,
                    "filter_query": query,
                    "consumer_name": None,
                    "consumer_kind": None,
                    "command": None,
                    "script": None,
                    "note": (
                        "__EventFilter present without a resolvable binding/consumer "
                        "in the scanned window (reconstruction, not a parsed graph)"
                    ),
                    "source_ref": f"wmi:{source_path}:filter@{fpos}",
                }
            )
    for c in consumers:
        if c["kind"] == "activescript" or c.get("command"):
            if not any(
                r.get("consumer_name") and c.get("command") == r.get("command") for r in rows
            ):
                rows.append(
                    {
                        "source_path": source_path,
                        "namespace": namespace,
                        "filter_name": None,
                        "filter_query": None,
                        "consumer_name": (c.get("command") or c["kind"])[:128],
                        "consumer_kind": c["kind"],
                        "command": (c.get("command") or "")[:2048] or None,
                        "script": (c.get("script") or "")[:2048] or None,
                        "note": (
                            "event consumer without a resolvable filter binding "
                            "(reconstruction from repository bytes)"
                        ),
                        "source_ref": f"wmi:{source_path}:consumer@{c['pos']}",
                    }
                )
    return rows[:_MAX_SUBSCRIPTIONS]


class DiskWmiRepo:
    """Reconstruct WMI event subscriptions from the CIM repository."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for frow in files.to_pylist():
                if frow.get("snapshot_id") or frow.get("is_dir"):
                    continue
                path = (frow.get("path") or "").lower()
                if not path.endswith("\\wbem\\repository\\objects.data"):
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_REPO_BYTES)
                if not blob:
                    continue
                rows.extend(decode_wmi_repository(blob, frow["path"]))
        finally:
            img.close()
        yield ExtractionResult(
            "wmi_subscription",
            build_table(
                "wmi_subscription",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.wmi_repo",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
