"""Standalone HTML report (English / Arabic RTL). Everything from the case is HTML-escaped:
process names and command lines come from evidence and are attacker-controlled."""

from __future__ import annotations

from html import escape

from dfp.core.analysis_data import load_artifacts
from dfp.core.case import Case
from dfp.core.graph import build_graph_tables, process_tree
from dfp.core.pipeline import load_findings
from dfp.core.store import Catalog

STRINGS = {
    "en": {
        "title": "Analysis report",
        "case": "Case",
        "evidence": "Evidence",
        "path": "Path",
        "findings": "Findings",
        "none": "No findings above the reporting threshold.",
        "severity": "Severity",
        "score": "Score",
        "chain": "Evidence chain",
        "cluster": "Grouped: same finding on several entities",
        "role": "Role",
        "signal": "Signal",
        "entity": "Entity",
        "weight": "Weight",
        "counted": "Counted",
        "missing": "Not observed (would raise confidence)",
        "benign": "Possible benign explanations",
        "attack": "ATT&CK techniques",
        "tree": "Process tree",
        "custody": "Chain of custody",
        "entries": "entries",
        "valid": "hash chain verified",
        "yes": "yes",
        "no": "no (same group)",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "note": "Scores are uncalibrated relative rankings, not probabilities.",
        "version": "version",
        "formula": "Score breakdown",
    },
    "ar": {
        "title": "تقرير التحليل",
        "case": "القضية",
        "evidence": "الدليل",
        "path": "المسار",
        "findings": "النتائج",
        "none": "لا توجد نتائج فوق عتبة الإبلاغ.",
        "severity": "الخطورة",
        "score": "الدرجة",
        "chain": "سلسلة الأدلة",
        "cluster": "مجمّعة: النتيجة نفسها على عدة كيانات",
        "role": "الدور",
        "signal": "الإشارة",
        "entity": "الكيان",
        "weight": "الوزن",
        "counted": "محسوبة",
        "missing": "غير مرصود (وجوده يرفع الثقة)",
        "benign": "تفسيرات بريئة محتملة",
        "attack": "تقنيات ATT&CK",
        "tree": "شجرة العمليات",
        "custody": "سجل الحيازة",
        "entries": "سجل",
        "valid": "سلسلة التجزئة سليمة",
        "yes": "نعم",
        "no": "لا (نفس المجموعة)",
        "high": "عالية",
        "medium": "متوسطة",
        "low": "منخفضة",
        "note": "الدرجات ترتيب نسبي غير معايَر وليست احتمالات.",
        "version": "الإصدار",
        "formula": "تفصيل الدرجة",
    },
}

CSS = """
:root{--bg:#fff;--fg:#1b1f24;--mut:#59636e;--line:#d0d7de;--high:#cf222e;--medium:#bf8700;--low:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#9198a1;--line:#30363d}}
body{font:15px/1.55 system-ui,'Segoe UI',Tahoma,sans-serif;background:var(--bg);color:var(--fg);
max-width:960px;margin:2rem auto;padding:0 1rem}
h1,h2,h3{line-height:1.25}table{border-collapse:collapse;width:100%;margin:.5rem 0}
th,td{border:1px solid var(--line);padding:.35rem .6rem;text-align:start;vertical-align:top}
.sev{display:inline-block;padding:.1rem .6rem;border-radius:1rem;color:#fff;font-size:.85rem}
.sev.high{background:var(--high)}.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}
.mut{color:var(--mut)}code{font-family:ui-monospace,Consolas,monospace;font-size:.9em}
ul.tree,ul.tree ul{list-style:none;padding-inline-start:1.2rem}
"""


def _tree_html(nodes: list[dict]) -> str:
    out = ["<ul class='tree'>"]
    for n in nodes:
        out.append(f"<li><code>{n['pid']}</code> {escape(str(n['name']))}")
        if n["children"]:
            out.append(_tree_html(n["children"]))
        out.append("</li>")
    out.append("</ul>")
    return "".join(out)


def render_report(case: Case, evidence_ref: str, *, lang: str = "en") -> str:
    t = STRINGS[lang]
    ev = case.get_evidence(evidence_ref)
    with Catalog(case.catalog_path, read_only=True) as cat:
        findings = load_findings(cat, ev.cache_key)
        tables = load_artifacts(cat, ev.cache_key)
    tree = process_tree(tables, build_graph_tables(tables))
    n_entries = case.custody.verify()
    e = escape
    parts = [
        f"<!doctype html><html lang='{lang}' dir='{'rtl' if lang == 'ar' else 'ltr'}'><head>",
        f"<meta charset='utf-8'><title>{e(t['title'])}</title><style>{CSS}</style></head><body>",
        f"<h1>{e(t['title'])}</h1>",
        f"<p><b>{e(t['case'])}:</b> {e(case.meta()['name'])}<br>"
        f"<b>{e(t['evidence'])}:</b> <code>{e(ev.evidence_id)}</code><br>"
        f"<b>{e(t['path'])}:</b> <code>{e(ev.path)}</code></p>",
        f"<p class='mut'>{e(t['note'])}</p>",
        f"<h2>{e(t['findings'])}</h2>",
    ]
    if not findings:
        parts.append(f"<p>{e(t['none'])}</p>")
    for f in findings:
        sev = f["severity"]
        parts.append(
            f"<h3>{e(f['title'])} <span class='sev {e(sev)}'>{e(t[sev])}</span></h3>"
            f"<p class='mut'><code>{e(f['hypothesis_id'])}</code> {e(t['version'])} "
            f"{e(f['hypothesis_version'])} · {e(t['score'])}: {f['score']}</p>"
            f"<h4>{e(t['chain'])}</h4><table><tr><th>{e(t['role'])}</th><th>{e(t['signal'])}</th>"
            f"<th>{e(t['entity'])}</th><th>{e(t['weight'])}</th><th>{e(t['counted'])}</th></tr>"
        )
        for c in f["chain"]:
            parts.append(
                f"<tr><td>{e(c['role'])}</td><td><code>{e(c['signal_id'])}</code><br>"
                f"{e(c['summary'])}</td><td>{e(str(c['label']))}</td><td>{c['weight']}</td>"
                f"<td>{e(t['yes'] if c['counted'] else t['no'])}</td></tr>"
            )
        parts.append("</table>")
        v = f.get("verification") or {}
        cl = v.get("cluster")
        if cl:
            rows = "".join(
                f"<li>{e(', '.join(m['labels']))} — {m['score']}</li>" for m in cl["members"]
            )
            parts.append(f"<h4>{e(t['cluster'])} ({cl['size']})</h4><ul>{rows}</ul>")
        if "prior" in v:
            terms = [f"{v['prior']:+.1f} (prior)"]
            terms += [f"{g['weight']:+.1f} ({e(name)})" for name, g in v["groups"].items()]
            terms.append(f"{v['synergy_total']:+.1f} (relations x{v['relations_satisfied']})")
            parts.append(
                f"<p class='mut'><b>{e(t['formula'])}:</b> <bdi dir='ltr'><code>"
                f"{' '.join(terms)} = {f['score']}</code></bdi></p>"
            )
        if f["missing"]:
            parts.append(f"<h4>{e(t['missing'])}</h4><ul>")
            parts += [f"<li><code>{e(m)}</code></li>" for m in f["missing"]]
            parts.append("</ul>")
        if f["benign"]:
            parts.append(f"<h4>{e(t['benign'])}</h4><ul>")
            parts += [f"<li>{e(b)}</li>" for b in f["benign"]]
            parts.append("</ul>")
        if f["attack"]:
            techniques = ", ".join(
                f"{e(a['technique'])} (ATT&amp;CK v{e(a['attack_version'])})" for a in f["attack"]
            )
            parts.append(f"<p><b>{e(t['attack'])}:</b> {techniques}</p>")
    parts.append(f"<h2>{e(t['tree'])}</h2>{_tree_html(tree)}")
    parts.append(
        f"<h2>{e(t['custody'])}</h2><p>{n_entries} {e(t['entries'])} — {e(t['valid'])}</p>"
    )
    parts.append("</body></html>")
    return "".join(parts)
