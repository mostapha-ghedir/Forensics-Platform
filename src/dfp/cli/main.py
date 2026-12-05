"""Minimal CLI for the foundation slice: cases, evidence, custody."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dfp.core.case import Case, CaseError, CustodyError, EvidenceChanged
from dfp.core.pipeline import analyze, analyze_fusion, load_findings
from dfp.core.plugins import PluginRegistry, discover_packs
from dfp.core.store import Catalog
from dfp.reports import render_report


def _cmd_case_init(args: argparse.Namespace) -> int:
    case = Case.init(args.path, args.name)
    print(f"case created: {case.root}")
    return 0


def _cmd_evidence_add(args: argparse.Namespace) -> int:
    case = Case.open(args.case)
    rec = case.register_evidence(args.path, args.kind, host_id=args.host_id)
    print(f"registered: {rec.evidence_id}  ({rec.size} bytes) - hashing in background...")
    case.wait_hashes()
    rec = case.get_evidence(rec.fingerprint)
    print(f"sha256: {rec.sha256}")
    case.close()
    return 0


def _cmd_evidence_list(args: argparse.Namespace) -> int:
    for r in Case.open(args.case).list_evidence():
        print(f"{r.evidence_id}\t{r.kind}\t{r.size}\t{r.path}")
    return 0


def _cmd_evidence_verify(args: argparse.Namespace) -> int:
    Case.open(args.case).verify_evidence(args.evidence)
    print("evidence unchanged")
    return 0


def _cmd_plugins_list(args: argparse.Namespace) -> int:
    for e in PluginRegistry.from_packs(discover_packs()).all():
        m = e.manifest
        print(f"{m.kind.value:<11} {m.id:<48} {m.version}")
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    case = Case.open(args.case)
    registry = PluginRegistry.from_packs(discover_packs())
    res = analyze(
        case,
        args.evidence,
        registry,
        budget_seconds=args.budget,
        extractor_timeout=args.extractor_timeout,
    )
    print(
        f"analysis done: {len(res.signals)} signals, {len(res.findings)} findings, "
        f"{res.rounds} verification round(s)"
    )
    for f in res.findings:
        print(f"  [{f.severity.upper():<6}] {f.score:>6.2f}  {f.title}  ({f.hypothesis_id})")
    for ext, err in res.failures.items():
        print(f"  extractor failed: {ext}: {err}", file=sys.stderr)
    for ext, why in res.skipped.items():
        print(f"  extractor skipped (not configured): {ext}: {why}", file=sys.stderr)
    if res.budget_exhausted:
        print("  note: time/round budget exhausted before verification finished")
    return 0


def _cmd_fusion(args: argparse.Namespace) -> int:
    case = Case.open(args.case)
    registry = PluginRegistry.from_packs(discover_packs())
    res = analyze_fusion(
        case,
        args.evidence,
        registry,
        budget_seconds=args.budget,
        extractor_timeout=args.extractor_timeout,
    )
    print(
        f"fusion done: {len(res.signals)} signals, {len(res.findings)} findings "
        f"(evidence key {res.evidence_key})"
    )
    for f in res.findings:
        print(f"  [{f.severity.upper():<6}] {f.score:>6.2f}  {f.title}  ({f.hypothesis_id})")
    return 0


def _cmd_findings(args: argparse.Namespace) -> int:
    case = Case.open(args.case)
    ev = case.get_evidence(args.evidence)
    with Catalog(case.catalog_path, read_only=True) as cat:
        for f in load_findings(cat, ev.cache_key):
            print(f"[{f['severity'].upper()}] {f['score']:.2f} {f['title']} ({f['hypothesis_id']})")
            for c in f["chain"]:
                print(f"    - {c['role']}: {c['summary']} [{c['label']}] w={c['weight']}")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    case = Case.open(args.case)
    html = render_report(case, args.evidence, lang=args.lang)
    out = Path(args.out) if args.out else case.reports_dir / f"report-{args.lang}.html"
    out.write_text(html, encoding="utf-8")
    print(f"report written: {out}")
    return 0


def _free_port(start: int, tries: int = 20) -> int:
    import socket

    for port in range(start, start + tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise CaseError(f"no free port in {start}..{start + tries - 1}")


def _cmd_serve(args: argparse.Namespace) -> int:
    import secrets
    import webbrowser

    import uvicorn

    from dfp.api.app import create_app

    token = secrets.token_urlsafe(24)
    app = create_app(Path(args.case), token)
    port = _free_port(args.port)
    url = f"http://127.0.0.1:{port}/#t={token}"
    print(f"open: {url}")
    print("(local only; Ctrl+C to stop)")
    if args.open:
        webbrowser.open(url)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="info")  # never 0.0.0.0
    return 0


def _cmd_custody_show(args: argparse.Namespace) -> int:
    for e in Case.open(args.case).custody.entries():
        print(f"{e['seq']:>4}  {e['ts']}  {e['actor']:<12} {e['action']}  {e['details']}")
    return 0


def _cmd_custody_verify(args: argparse.Namespace) -> int:
    n = Case.open(args.case).custody.verify()
    print(f"custody log OK ({n} entries)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dfp")
    sub = p.add_subparsers(dest="group", required=True)

    case = sub.add_parser("case").add_subparsers(dest="cmd", required=True)
    c = case.add_parser("init")
    c.add_argument("path")
    c.add_argument("--name", required=True)
    c.set_defaults(func=_cmd_case_init)

    ev = sub.add_parser("evidence").add_subparsers(dest="cmd", required=True)
    a = ev.add_parser("add")
    a.add_argument("case")
    a.add_argument("path")
    a.add_argument("--kind", choices=["memory", "disk"], default="memory")
    a.add_argument("--host-id", default=None)
    a.set_defaults(func=_cmd_evidence_add)
    ls = ev.add_parser("list")
    ls.add_argument("case")
    ls.set_defaults(func=_cmd_evidence_list)
    vf = ev.add_parser("verify")
    vf.add_argument("case")
    vf.add_argument("evidence")
    vf.set_defaults(func=_cmd_evidence_verify)

    pl = sub.add_parser("plugins").add_subparsers(dest="cmd", required=True)
    pl.add_parser("list").set_defaults(func=_cmd_plugins_list)

    an = sub.add_parser("analyze")
    an.add_argument("case")
    an.add_argument("evidence")
    an.add_argument("--budget", type=float, default=600, help="seconds for deepening rounds")
    an.add_argument(
        "--extractor-timeout", type=float, default=300, help="per-extractor timeout (seconds)"
    )
    an.set_defaults(func=_cmd_analyze)

    fu = sub.add_parser("fusion")
    fu.add_argument("case")
    fu.add_argument(
        "--evidence",
        action="append",
        required=True,
        help="evidence reference (fingerprint); repeat for each evidence",
    )
    fu.add_argument("--budget", type=float, default=300, help="seconds for fusion analysis")
    fu.add_argument(
        "--extractor-timeout", type=float, default=300, help="per-extractor timeout (seconds)"
    )
    fu.set_defaults(func=_cmd_fusion)

    sv = sub.add_parser("serve")
    sv.add_argument("case")
    sv.add_argument("--port", type=int, default=8765, help="first port to try")
    sv.add_argument("--open", action="store_true", help="open the browser")
    sv.set_defaults(func=_cmd_serve)

    fi = sub.add_parser("findings")
    fi.add_argument("case")
    fi.add_argument("evidence")
    fi.set_defaults(func=_cmd_findings)

    rp = sub.add_parser("report")
    rp.add_argument("case")
    rp.add_argument("evidence")
    rp.add_argument("--lang", choices=["en", "ar"], default="en")
    rp.add_argument("--out", default=None)
    rp.set_defaults(func=_cmd_report)

    cu = sub.add_parser("custody").add_subparsers(dest="cmd", required=True)
    s = cu.add_parser("show")
    s.add_argument("case")
    s.set_defaults(func=_cmd_custody_show)
    v = cu.add_parser("verify")
    v.add_argument("case")
    v.set_defaults(func=_cmd_custody_verify)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (CaseError, CustodyError, EvidenceChanged) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
