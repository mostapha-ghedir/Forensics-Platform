"""Deep extractor: browser forensics (Chromium Chrome/Edge + Firefox).

Provided artifacts: browser_history. Requires file_record.

Chromium profile databases (History: SQLite urls/visits/downloads/
keyword_search_terms, WebKit-epoch microseconds) and Firefox profile
databases (places.sqlite: moz_places/moz_bookmarks/moz_historyvisits,
PRAGMA-epoch microseconds) are read with the stdlib sqlite3 engine —
structure-aware querying, not string carving. The -wal companion is read
when present: db+wal are copied side by side and opened together so
committed-but-not-checkpointed rows are recovered. A damaged database
yields its decodable rows (per-db try) and never aborts the extractor.

Passwords/auth tokens are deliberately NOT read; only history, visits,
downloads and search terms (the forensic activity record).
"""

from __future__ import annotations

import re
import sqlite3
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_DB_BYTES = 512 * 1024 * 1024
_MAX_ROWS = 20_000
_WEBKIT_EPOCH = 11644473600


def _webkit_us(value) -> datetime | None:
    if not isinstance(value, int) or not value:
        return None
    try:
        return datetime.fromtimestamp(value / 1_000_000 - _WEBKIT_EPOCH, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _pragma_us(value) -> datetime | None:
    if not isinstance(value, int) or not value:
        return None
    try:
        return datetime.fromtimestamp(value / 1_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


_CHROMIUM_RE = re.compile(
    r"\\users\\([^\\]+)\\appdata\\local\\(google\\chrome|microsoft\\edge)\\"
    r"user data\\([^\\]+)\\history$",
    re.I,
)
_FIREFOX_RE = re.compile(
    r"\\users\\([^\\]+)\\appdata\\roaming\\mozilla\\firefox\\profiles\\([^\\]+)\\places\.sqlite$",
    re.I,
)


def _extract_chromium(path: Path) -> list[dict]:
    out: list[dict] = []
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        urls = {r[0]: r[1] for r in con.execute("SELECT id, url FROM urls")}
        for _id, url, title, count, last in con.execute(
            "SELECT id, url, title, visit_count, last_visit_time FROM urls"
        ):
            out.append(
                {
                    "entry_kind": "url",
                    "url": url,
                    "title": title,
                    "visit_count": count,
                    "last_visit_time": _webkit_us(last),
                }
            )
        for _id, url_id, t, frm in con.execute(
            "SELECT id, url, visit_time, from_visit FROM visits"
        ):
            out.append(
                {
                    "entry_kind": "visit",
                    "url": urls.get(url_id),
                    "from_visit_url": None,
                    "visit_time": _webkit_us(t),
                    "note": f"from_visit={frm}" if frm else None,
                }
            )
        for target, received, total, danger, start in con.execute(
            "SELECT target_path, received_bytes, total_bytes, danger_type,"
            " start_time FROM downloads"
        ):
            out.append(
                {
                    "entry_kind": "download",
                    "target_path": target,
                    "download_path": target,
                    "received_bytes": received,
                    "total_bytes": total,
                    "danger_type": danger,
                    "visit_time": _webkit_us(start),
                }
            )
        for term, url_id in con.execute(
            "SELECT term, url_id FROM keyword_search_terms"
        ):
            out.append(
                {
                    "entry_kind": "search",
                    "search_term": term,
                    "url": urls.get(url_id),
                }
            )
    finally:
        con.close()
    return out


def _extract_firefox(path: Path) -> list[dict]:
    out: list[dict] = []
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        places = {r[0]: r[1] for r in con.execute("SELECT id, url FROM moz_places")}
        for _id, url, title, count, last in con.execute(
            "SELECT id, url, title, visit_count, last_visit_date FROM moz_places"
        ):
            out.append(
                {
                    "entry_kind": "url",
                    "url": url,
                    "title": title,
                    "visit_count": count,
                    "last_visit_time": _pragma_us(last),
                }
            )
        for _id, place_id, t in con.execute(
            "SELECT id, place_id, visit_date FROM moz_historyvisits"
        ):
            out.append(
                {
                    "entry_kind": "visit",
                    "url": places.get(place_id),
                    "visit_time": _pragma_us(t),
                }
            )
        for _id, fk, title in con.execute("SELECT id, fk, title FROM moz_bookmarks"):
            out.append(
                {
                    "entry_kind": "url",
                    "url": places.get(fk),
                    "title": title,
                    "note": "bookmarked",
                }
            )
    finally:
        con.close()
    return out


class DiskBrowser:
    """Chromium (Chrome/Edge) and Firefox history: urls, visits, downloads,
    search terms — incl. WAL-recovered rows."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for r in files.to_pylist():
                if r.get("is_deleted") or r.get("is_dir") or r.get("snapshot_id"):
                    continue
                path = r.get("path") or ""
                lower = path.lower()
                browser = profile = None
                m = _CHROMIUM_RE.search(lower)
                if m:
                    browser = "edge" if "edge" in m.group(2) else "chrome"
                    profile = m.group(3)
                else:
                    m = _FIREFOX_RE.search(lower)
                    if m:
                        browser = "firefox"
                        profile = m.group(2)
                if browser is None:
                    continue
                fs = _tsk.open_volume_fs(img, int(r.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(path), _MAX_DB_BYTES)
                if not blob or not blob.startswith(b"SQLite format 3\x00"):
                    continue
                wal = _tsk.read_file_bytes(fs, _tsk.tsk_path(path) + "-wal", _MAX_DB_BYTES)
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp) / "db.sqlite"
                    base.write_bytes(blob)
                    if wal:
                        # same-directory -wal: sqlite recovers committed frames
                        (Path(tmp) / "db.sqlite-wal").write_bytes(wal)
                    try:
                        parsed = (
                            _extract_firefox(base)
                            if browser == "firefox"
                            else _extract_chromium(base)
                        )
                    except sqlite3.DatabaseError:
                        continue  # damaged db: others still process
                for row in parsed[: _MAX_ROWS]:
                    row.update(
                        browser=browser,
                        profile=profile,
                        source_path=path,
                        source_ref=f"browser:{browser}:{path}",
                    )
                    rows.append(row)
        finally:
            img.close()
        if not rows:
            return
        yield ExtractionResult(
            "browser_history",
            build_table(
                "browser_history",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.browser",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
