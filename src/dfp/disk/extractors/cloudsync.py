"""Deep extractor: cloud-synchronization client evidence.

Provided artifacts: sync_trace. Requires file_record.

Detects OneDrive, Google Drive, Dropbox and Box presence from their
well-known filesystem footprints, and records what the footprint honestly
supports: sync roots, install evidence, last-activity bounds (log mtimes)
and account hints (identifiers parsed from configuration text — an email in
a config file is an identifier, not a credential).

No passwords, tokens, keys or file contents are extracted (project policy);
rows say which evidence produced them. Dropbox info.json is parsed as JSON;
OneDrive Personal/Business settings .ini files as text; Google Drive/Box
are presence + timestamp evidence only (their state databases are opaque
binary/LevelDB formats whose internals are not documented enough to decode
honestly).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_TEXT_BYTES = 1024 * 1024
_MAX_ROWS = 2000
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


_CLIENTS = {
    "onedrive": {
        "install": re.compile(
            r"\\users\\[^\\]+\\appdata\\local\\microsoft\\onedrive\\", re.I
        ),
        "sync_root": re.compile(
            r"\\users\\[^\\]+\\onedrive(?:[ -][^\\]+)?(\\|$)", re.I
        ),
        "config": re.compile(
            r"\\users\\[^\\]+\\appdata\\local\\microsoft\\onedrive\\settings\\"
            r"(personal|business)[^\\]*\\[^\\]+\.ini$",
            re.I,
        ),
    },
    "gdrive": {
        "install": re.compile(
            r"\\users\\[^\\]+\\appdata\\(?:local|roaming)\\google\\drive(?:fs)?(\\|$)",
            re.I,
        ),
        "sync_root": re.compile(r"\\users\\[^\\]+\\google drive(\\|$)", re.I),
        "config": None,
    },
    "dropbox": {
        "install": re.compile(r"\\users\\[^\\]+\\appdata\\(?:local|roaming)\\dropbox\\", re.I),
        "sync_root": re.compile(r"\\users\\[^\\]+\\dropbox(\\|$)", re.I),
        "config": re.compile(r"\\users\\[^\\]+\\appdata\\local\\dropbox\\info\.json$", re.I),
    },
    "box": {
        "install": re.compile(r"\\users\\[^\\]+\\appdata\\local\\box\\box(\\|$)", re.I),
        "sync_root": re.compile(r"\\users\\[^\\]+\\box(\\|$)", re.I),
        "config": None,
    },
}


def parse_config_text(text: str) -> list[str]:
    """Account hints (emails) from a client configuration text."""
    return list(dict.fromkeys(_EMAIL_RE.findall(text)))[:4]


def parse_dropbox_info_json(text: str) -> list[dict]:
    """Dropbox info.json: personal/business roots (+ user_id fields)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out = []
    for scope in ("personal", "business"):
        node = data.get(scope) or {}
        root = node.get("root_path") or node.get("path")
        if root:
            out.append({"scope": scope, "sync_root": root})
    return out


class DiskCloudSync:
    """Inventory cloud-sync clients from their filesystem footprints."""

    manifest: PluginManifest

    @staticmethod
    def _read_config(img, offset_by_path: dict, cfg: str) -> bytes | None:
        fs = _tsk.open_volume_fs(img, offset_by_path.get(cfg, 0))
        if fs is None:
            return None
        return _tsk.read_file_bytes(fs, _tsk.tsk_path(cfg), _MAX_TEXT_BYTES)

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        found: dict[str, dict] = {}
        offset_by_path = {
            frow.get("path"): int(frow.get("volume_offset") or 0)
            for frow in files.to_pylist()
        }
        try:
            for frow in files.to_pylist():
                if frow.get("snapshot_id") or frow.get("is_dir"):
                    continue
                path = frow.get("path") or ""
                low = path.lower()
                mtime = frow.get("mtime")
                for client, spec in _CLIENTS.items():
                    state = found.setdefault(client, {"installs": 0, "roots": set(),
                                                      "last": None, "configs": []})
                    if spec["install"].search(low):
                        state["installs"] += 1
                        if mtime and (state["last"] is None or mtime > state["last"]):
                            state["last"] = mtime
                    if spec["sync_root"].search(low) and not state["roots"]:
                        state["roots"].add(path.rsplit("\\", 1)[0])
                    if spec["config"] and spec["config"].search(low):
                        state["configs"].append(path)
            for client, state in found.items():
                if not state["installs"] and not state["roots"] and not state["configs"]:
                    continue
                if len(rows) >= _MAX_ROWS:
                    break
                if client == "dropbox":
                    for cfg in state["configs"][:2]:
                        blob = self._read_config(img, offset_by_path, cfg)
                        if not blob:
                            continue
                        for entry in parse_dropbox_info_json(
                            blob.decode("utf-8", "replace")
                        ):
                            rows.append(
                                {
                                    "client": client,
                                    "evidence_path": cfg,
                                    "sync_root": entry["sync_root"],
                                    "account_hint": None,
                                    "last_activity": state["last"],
                                    "note": f"dropbox info.json ({entry['scope']} scope)",
                                    "source_ref": f"sync:{cfg}",
                                }
                            )
                for cfg in state["configs"][:2]:
                    if client == "dropbox":
                        continue
                    blob = self._read_config(img, offset_by_path, cfg)
                    if not blob:
                        continue
                    hints = parse_config_text(blob.decode("utf-8", "replace"))
                    for hint in hints:
                        rows.append(
                            {
                                "client": client,
                                "evidence_path": cfg,
                                "sync_root": None,
                                "account_hint": hint,
                                "last_activity": None,
                                "note": "identifier parsed from client config text "
                                "(not a credential)",
                                "source_ref": f"sync:{cfg}",
                            }
                        )
                roots = sorted(state["roots"])[:3]
                rows.append(
                    {
                        "client": client,
                        "evidence_path": f"(filesystem footprint: "
                        f"{state['installs']} install paths)",
                        "sync_root": roots[0] if roots else None,
                        "account_hint": None,
                        "last_activity": state["last"],
                        "note": (
                            "presence + activity bound from path footprint and mtimes; "
                            f"sync roots seen: {roots if roots else 'none'}; "
                            "opaque client state databases not decoded"
                        ),
                        "source_ref": f"sync:{client}:footprint",
                    }
                )
        finally:
            img.close()
        yield ExtractionResult(
            "sync_trace",
            build_table(
                "sync_trace",
                rows,
                evidence_key=ek,
                extractor_id="disk.cloudsync",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
