"""Optional extractor: plaso super-timeline enrichment (ADR-0037).

Provided artifacts: timeline_event. Runs log2timeline + psort as SUBPROCESS
stages (plaso is heavy: ~150 MB RAM per worker; never imported as a library —
the same boundary dfp uses for volatility 3). Selected plaso data types are
mapped into the dfp timeline_event artifact so the unified timeline gains
parsers dfp does not implement natively (browser sqlite, plist, text logs,
libyal formats through plaso's 247 parsers/plugins).

When the tools are missing this is an honest ExtractorSkipped: the optional
engine is detected at run time and nothing is a runtime dependency
(pyproject gains no plaso entry).
"""

from __future__ import annotations

import csv
import shutil
import subprocess
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table

# plaso data types that carry the story of the host; everything else is noise
# for detection purposes (dfp's own extractors cover the Windows-native ones).
_WANTED_DATA_TYPES = (
    "windows:registry",
    "windows:evtx",
    "fs:ntfs",
    "fs:fat",
    "windows:tasks",
    "windows:lnk",
    "windows:prefetch",
    "shell:item",
    "chrome:history",
    "firefox:downloads",
    "sqlite:chrome:history",
    "safari:history",
    "browser:history",
    "pe_compilation",
)

_TIMEOUT = 60 * 20


def _iso_to_dt(text: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


class DiskPlaso:
    """Bridge to log2timeline/psort: the super-timeline as an enrichment
    stage, mapped into dfp timeline_event rows."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        l2t = shutil.which("log2timeline") or shutil.which("log2timeline.py")
        psort = shutil.which("psort") or shutil.which("psort.py")
        if not l2t or not psort:
            raise ExtractorSkipped(
                "plaso not installed (log2timeline/psort not on PATH); "
                "the super-timeline enrichment stays disabled"
            )

        ek = request.evidence.cache_key
        out_dir = Path(request.out_dir) / "plaso"
        out_dir.mkdir(parents=True, exist_ok=True)
        plaso_file = out_dir / "disk.plaso"
        csv_file = out_dir / "timeline.csv"

        # stage 1: log2timeline over the raw image (parsers can be narrowed
        # with params.parsers, passed through as a comma list)
        parsers = request.params.get("parsers")
        cmd = [l2t, "--storage-file", str(plaso_file)]
        if parsers:
            cmd += ["--parsers", str(parsers)]
        cmd += [
            "--partitions",
            str(request.params.get("partition", "all")),
            "status",
            str(request.evidence.path),
        ]
        proc = subprocess.run(  # noqa: S603 - fixed argv, evidence path is not a shell string
            cmd, capture_output=True, text=True, timeout=_TIMEOUT
        )
        if proc.returncode != 0 or not plaso_file.exists():
            raise ExtractorSkipped(f"log2timeline failed: {(proc.stderr or proc.stdout)[-400:]}")

        # stage 2: psort to l2tcsv, then map selected rows
        proc = subprocess.run(  # noqa: S603 - fixed argv
            [psort, "-o", "l2tcsv", "-w", str(csv_file), str(plaso_file)],
            capture_output=True,
            text=True,
            timeout=_TIMEOUT,
        )
        if proc.returncode != 0 or not csv_file.exists():
            raise ExtractorSkipped(f"psort failed: {(proc.stderr or proc.stdout)[-400:]}")

        rows: list[dict] = []
        max_rows = int(request.params.get("max_rows", 50_000))
        with csv_file.open(newline="", encoding="utf-8", errors="replace") as fh:
            reader = csv.DictReader(fh)
            for rec in reader:
                if len(rows) >= max_rows:
                    break
                dtype = rec.get("type") or rec.get("data_type") or ""
                if not dtype or not dtype.startswith(_WANTED_DATA_TYPES):
                    continue
                rows.append(
                    {
                        "time": _iso_to_dt(rec.get("datetime") or ""),
                        "source": "plaso",
                        "event_kind": dtype,
                        "summary": rec.get("message", "")[:400],
                        "ref_entity_id": None,
                        "detail": rec.get("display_name") or rec.get("filename") or "",
                        "source_ref": f"plaso:{rec.get('timestamp_desc', '')}:{dtype}",
                    }
                )
        yield ExtractionResult(
            "timeline_event",
            build_table(
                "timeline_event",
                rows,
                evidence_key=ek,
                extractor_id="disk.plaso",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
