"""Local API. Threat model: a malicious web page in the user's browser must not be able to drive
this server (it may run with elevated rights), and evidence-derived text must never execute.

Defences: bind to 127.0.0.1 only (see `dfp serve`), Host-header allow-list (DNS rebinding),
per-run bearer token in a custom header (no CORS => cross-site requests cannot send it), strict
CSP, no inline scripts, UI renders with textContent only.
"""

from __future__ import annotations

import secrets
import threading
import time
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from dfp.api import tables as raw
from dfp.api import timeline as tl
from dfp.core.analysis_data import load_artifacts
from dfp.core.case import Case, CaseError
from dfp.core.graph import build_graph_tables, process_tree
from dfp.core.pipeline import analyze, load_findings, load_incidents
from dfp.core.plugins import PluginRegistry, discover_packs
from dfp.core.store import Catalog
from dfp.reports import render_report

UI_DIR = Path(__file__).parent / "ui"
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'"


class EvidenceIn(BaseModel):
    path: str
    kind: Literal["memory", "disk"] = "memory"
    host_id: str | None = None


class AnalyzeIn(BaseModel):
    evidence: str
    budget_seconds: float = 600
    extractor_timeout: float = 300


class _Job:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.state: dict[str, Any] = {"status": "idle"}
        self.progress: list[dict] = []

    def running(self) -> bool:
        return self.state.get("status") == "running"

    def add_progress(self, phase: str, status: str, message: str) -> None:
        import time

        self.progress.append(
            {
                "phase": phase,
                "status": status,
                "message": message,
                "ts": time.time(),
            }
        )


def create_app(
    case_root: Path,
    token: str,
    *,
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost"),
    registry: PluginRegistry | None = None,
) -> FastAPI:
    case = Case.open(case_root)
    registry = registry or PluginRegistry.from_packs(discover_packs())
    job = _Job()
    app = FastAPI(title="dfp", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = request.headers.get("host", "").rsplit(":", 1)[0].strip("[]")
        if host not in allowed_hosts:
            return JSONResponse({"detail": "bad host"}, status_code=400)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def unexpected(_request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": f"{type(exc).__name__}: {exc}"}, status_code=500)

    def auth(request: Request) -> None:
        given = request.headers.get("x-dfp-token", "")
        if not secrets.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "missing or wrong token")

    def reading() -> None:
        if job.running():
            raise HTTPException(503, "analysis running; try again when it finishes")

    def evidence_or_404(key: str):
        try:
            return case.get_evidence(key)
        except CaseError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(UI_DIR / "index.html")

    app.mount("/ui", StaticFiles(directory=UI_DIR), name="ui")

    api = dict(dependencies=[Depends(auth)])

    @app.get("/api/case", **api)
    def get_case() -> dict:
        return {**case.meta(), "custody_entries": case.custody.verify()}

    @app.get("/api/evidence", **api)
    def list_evidence() -> list[dict]:
        return [
            {**r.model_dump(), "evidence_id": r.evidence_id, "cache_key": r.cache_key}
            for r in case.list_evidence()
        ]

    @app.post("/api/evidence", **api)
    def add_evidence(body: EvidenceIn) -> dict:
        try:
            rec = case.register_evidence(body.path, body.kind, host_id=body.host_id)
        except CaseError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"evidence_id": rec.evidence_id, "cache_key": rec.cache_key}

    @app.post("/api/analyze", status_code=202, **api)
    def start_analysis(body: AnalyzeIn) -> dict:
        evidence = evidence_or_404(body.evidence)
        with job.lock:
            if job.running():
                raise HTTPException(409, "an analysis is already running")
            job.state = {
                "status": "running",
                "evidence": evidence.cache_key,
                "started": time.time(),
            }

        def work() -> None:
            try:

                def progress(phase: str, status: str, message: str) -> None:
                    job.add_progress(phase, status, message)

                res = analyze(
                    case,
                    evidence.cache_key,
                    registry,
                    budget_seconds=body.budget_seconds,
                    extractor_timeout=body.extractor_timeout,
                    progress_callback=progress,
                )
                job.state = {
                    "status": "done",
                    "evidence": evidence.cache_key,
                    "findings": len(res.findings),
                    "rounds": res.rounds,
                    "failures": res.failures,
                    "skipped": res.skipped,
                }
            except Exception as exc:  # noqa: BLE001 - surfaced to the UI
                job.state = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

        threading.Thread(target=work, daemon=True, name="dfp-analysis").start()
        return job.state

    @app.get("/api/jobs/current", **api)
    def job_status() -> dict:
        with job.lock:
            return {**job.state, "progress": job.progress}

    @app.get("/api/evidence/{key}/analysis", dependencies=[Depends(auth)])
    def analysis_status(key: str) -> dict:
        """Has an analysis completed for this evidence? (No findings is NOT the same as 'never
        analyzed': the UI must not tell a user "no attack found" before any analysis ran.)"""
        ev = evidence_or_404(key)
        entries = case.custody.entries()
        started = {
            e["details"].get("run_id"): e
            for e in entries
            if e["action"] == "analysis_started" and e["details"].get("evidence") == ev.evidence_id
        }
        done = [
            e
            for e in entries
            if e["action"] == "analysis_completed" and e["details"].get("run_id") in started
        ]
        last = done[-1] if done else None
        return {
            "analyzed": bool(done),
            "runs": len(done),
            "completed_at": last["ts"] if last else None,
            "failures": (last["details"].get("failures") or {}) if last else {},
            "skipped": (last["details"].get("skipped") or {}) if last else {},
            "budget_exhausted": bool(last and last["details"].get("budget_exhausted")),
        }

    @app.get("/api/evidence/{key}/findings", dependencies=[Depends(auth), Depends(reading)])
    def findings(key: str) -> list[dict]:
        ev = evidence_or_404(key)
        with Catalog(case.catalog_path, read_only=True) as cat:
            return load_findings(cat, ev.cache_key)

    @app.get("/api/evidence/{key}/signals", dependencies=[Depends(auth), Depends(reading)])
    def signals(key: str) -> list[dict]:
        ev = evidence_or_404(key)
        with Catalog(case.catalog_path, read_only=True) as cat:
            return cat.query(
                "SELECT signal_id, entity_id, summary, weight, grp FROM signals "
                "WHERE evidence_key = ? ORDER BY weight DESC",
                [ev.cache_key],
            ).to_pylist()

    @app.get("/api/evidence/{key}/tree", dependencies=[Depends(auth), Depends(reading)])
    def tree(key: str) -> list[dict]:
        ev = evidence_or_404(key)
        with Catalog(case.catalog_path, read_only=True) as cat:
            tables = load_artifacts(cat, ev.cache_key)
        return process_tree(tables, build_graph_tables(tables))

    @app.get("/api/evidence/{key}/graph", dependencies=[Depends(auth), Depends(reading)])
    def graph(key: str) -> dict:
        ev = evidence_or_404(key)
        with Catalog(case.catalog_path, read_only=True) as cat:
            # The analysis stores the graph in the catalog: reading it is instant. Rebuilding it
            # from every artifact table (millions of handle rows) is only the fallback.
            nodes = cat.query(
                "SELECT entity_id, kind, label, props FROM nodes WHERE evidence_key = ?",
                [ev.cache_key],
            ).to_pylist()
            if nodes:
                edges = cat.query(
                    "SELECT src, dst, kind, source_ref FROM edges WHERE evidence_key = ?",
                    [ev.cache_key],
                ).to_pylist()
                return {"nodes": nodes, "edges": edges}
            tables = load_artifacts(cat, ev.cache_key)
        g = build_graph_tables(tables)
        return {
            "nodes": g.nodes.to_pylist(),
            "edges": g.edges.to_pylist(),
        }

    def raw_call(fn, *args, **kwargs):
        try:
            return fn(case.catalog_path, case.artifacts_dir, *args, **kwargs)
        except raw.TableError as exc:
            raise HTTPException(exc.status, str(exc)) from exc

    read = dict(dependencies=[Depends(auth), Depends(reading)])

    @app.get("/api/evidence/{key}/tables", **read)
    def tables(key: str) -> list[dict]:
        """Every raw table the extractors produced for this evidence (name, rows, columns)."""
        return raw_call(raw.list_tables, evidence_or_404(key).cache_key)

    @app.get("/api/evidence/{key}/tables/{kind}/rows", **read)
    def table_rows(
        key: str,
        kind: str,
        limit: int = Query(100, ge=1, le=raw.MAX_LIMIT),
        offset: int = Query(0, ge=0),
        q: str = Query("", max_length=200),
        sort: str = Query("", max_length=80),
        dir: Literal["asc", "desc"] = "asc",
        filters: str = Query("", max_length=4000),
        cols: str = Query("", max_length=2000),
    ) -> dict:
        """One page of one raw table. Filtering, sorting and paging run inside DuckDB over the
        Parquet files, so memory and latency stay flat however large the table is."""
        return raw_call(
            raw.rows,
            evidence_or_404(key).cache_key,
            kind,
            limit=limit,
            offset=offset,
            q=q,
            sort=sort,
            direction=dir,
            filters=raw.parse_filters(filters),
            cols=[c for c in cols.split(",") if c] or None,
        )

    @app.get("/api/evidence/{key}/tables/{kind}/facet", **read)
    def table_facet(
        key: str,
        kind: str,
        column: str = Query(..., max_length=80),
        q: str = Query("", max_length=200),
        filters: str = Query("", max_length=4000),
    ) -> dict:
        return raw_call(
            raw.facet,
            evidence_or_404(key).cache_key,
            kind,
            column,
            q=q,
            filters=raw.parse_filters(filters),
        )

    @app.get("/api/evidence/{key}/tables/{kind}/row", **read)
    def table_row(
        key: str, kind: str, f: str = Query(..., max_length=300), n: int = Query(..., ge=0)
    ) -> dict:
        return raw_call(raw.row, evidence_or_404(key).cache_key, kind, f, n)

    # Kept for older clients: same data, now served from the Parquet files.
    @app.get("/api/evidence/{key}/artifact-types", **read)
    def artifact_types(key: str) -> list[dict]:
        return raw_call(raw.artifact_types, evidence_or_404(key).cache_key)

    @app.get("/api/evidence/{key}/artifacts/{kind}", **read)
    def artifacts(
        key: str,
        kind: str,
        limit: int = Query(50, ge=1, le=raw.MAX_LIMIT),
        offset: int = Query(0, ge=0),
    ) -> dict:
        return raw_call(raw.rows, evidence_or_404(key).cache_key, kind, limit=limit, offset=offset)

    @app.get("/api/evidence/{key}/incidents", **read)
    def incidents(key: str) -> list[dict]:
        """Incidents: findings, signals and structure joined into one attack story each."""
        ev = evidence_or_404(key)
        with Catalog(case.catalog_path, read_only=True) as cat:
            return load_incidents(cat, ev.cache_key)

    @app.get("/api/evidence/{key}/timeline", **read)
    def timeline(
        key: str,
        start: str = Query("", max_length=40),
        end: str = Query("", max_length=40),
        q: str = Query("", max_length=200),
        kinds: str = Query("", max_length=200),
        only_flagged: bool = False,
        limit: int = Query(300, ge=1, le=tl.MAX_LIMIT),
        offset: int = Query(0, ge=0),
    ) -> dict:
        """Every timestamp in the image, merged and sorted; events on
        flagged entities are marked."""
        ev = evidence_or_404(key)
        with Catalog(case.catalog_path, read_only=True) as cat:
            flagged: set[str] = set()
            for f in load_findings(cat, ev.cache_key):
                flagged.update(f.get("entities") or [])
            for i in load_incidents(cat, ev.cache_key):
                flagged.update(i.get("entities") or [])
        return raw_call(
            tl.timeline,
            ev.cache_key,
            start=start,
            end=end,
            q=q,
            kinds=[k for k in kinds.split(",") if k] or None,
            entities=sorted(flagged) if only_flagged else None,
            flagged=flagged,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/evidence/{key}/report", dependencies=[Depends(auth), Depends(reading)])
    def report(key: str, lang: Literal["en", "ar"] = "en") -> HTMLResponse:
        evidence_or_404(key)
        return HTMLResponse(render_report(case, key, lang=lang))

    @app.get("/api/custody", **api)
    def custody() -> list[dict]:
        return case.custody.entries()

    @app.get("/api/case/{name}/failures", **api)
    def case_failures(name: str) -> list[dict]:
        """Extractor failures from the custody log for this case."""
        if name != case.name:
            raise HTTPException(404, "case not found")
        entries = case.custody.entries()
        failures = []
        for e in entries:
            if e.get("action") == "extractor_failed":
                failures.append(
                    {
                        "ts": e.get("ts"),
                        "extractor": e.get("details", {}).get("extractor"),
                        "error": e.get("details", {}).get("error"),
                        "attempt": e.get("details", {}).get("attempt"),
                        "stderr": e.get("details", {}).get("stderr"),
                    }
                )
        return failures

    return app
