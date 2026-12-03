#!/usr/bin/env python3
"""Release gate: runs every check that must be green before a release, and reports PASS/WARN/FAIL.

  python tools/release_check.py                  initial-release gate (fast)
  python tools/release_check.py --full           + clean-clone install test (catches files that
                                                   exist on your disk but not in git)
  python tools/release_check.py --level public   stricter: independent ground truth is mandatory
  python tools/release_check.py --skip-tests     skip the slow test run (never for a real release)

Writes release-report.md (git-ignored). Exit code 1 if any FAIL. A gate that cannot fail is not a
gate: nothing is hidden or auto-fixed here.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.executable).parent
MIN_INDEPENDENT_FOR_PUBLIC = 10


@dataclass
class Result:
    gate: str
    status: str  # PASS | WARN | FAIL
    detail: str


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=kw.pop("cwd", ROOT), capture_output=True, text=True, **kw)


def git(*args: str) -> str:
    r = run(["git", *args])
    return r.stdout.strip() if r.returncode == 0 else ""


def gate_repo_state() -> Result:
    if not git("rev-parse", "--git-dir"):
        return Result("repo state", "FAIL", "not a git repository")
    dirty = git("status", "--porcelain")
    head = git("rev-parse", "--short", "HEAD")
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    if dirty:
        n = len(dirty.splitlines())
        return Result(
            "repo state", "WARN", f"{n} uncommitted change(s) on '{branch}': commit first"
        )
    return Result("repo state", "PASS", f"clean, '{branch}' at {head}")


def gate_state_fresh() -> Result:
    # Agent memory (docs/agent/STATE.md) is kept local and is not shipped in the
    # repository. When it is absent (fresh clone / CI) this gate is a no-op.
    if not Path("docs/agent/STATE.md").exists():
        return Result("agent memory", "PASS", "STATE.md not present (local-only); skipped")
    last = git("log", "-1", "--format=%H", "--", "docs/agent/STATE.md")
    if not last:
        return Result("agent memory", "FAIL", "docs/agent/STATE.md has no history")
    n = git("rev-list", "--count", f"{last}..HEAD", "--", "src", "tests", "tools", "eval")
    if n and int(n) > 0:
        return Result(
            "agent memory", "FAIL", f"{n} commit(s) changed code after STATE.md was updated"
        )
    return Result("agent memory", "PASS", "STATE.md is at least as new as the code")


EVIDENCE_EXT = {".raw", ".mem", ".dmp", ".vmem", ".e01", ".aff4", ".duckdb", ".parquet"}
GENERATED = {"calibrate.json", "eval_out.json", "phase0_report.json", "release-report.md"}


def gate_hygiene() -> Result:
    problems: list[str] = []
    for f in git("ls-files").splitlines():
        p = ROOT / f
        if p.suffix.lower() in EVIDENCE_EXT or p.name in GENERATED:
            problems.append(f"tracked file that must not be committed: {f}")
        elif p.is_file() and p.stat().st_size > 5_000_000:
            problems.append(f"tracked file over 5 MB: {f}")
        elif f.startswith("eval/") and p.suffix in {".yaml", ".json", ".py"} and p.is_file():
            # Match Windows drive paths like C:\ or D:/ but not URLs like https://
            text = p.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"(?<![A-Za-z])[A-Za-z]:[/\\]", text):
                problems.append(f"absolute Windows path committed in {f}")
    return Result("hygiene", "FAIL" if problems else "PASS", "; ".join(problems[:4]) or "ok")


def gate_lint() -> Result:
    a = run([sys.executable, "-m", "ruff", "check", "."])
    b = run([sys.executable, "-m", "ruff", "format", "--check", "."])
    if a.returncode or b.returncode:
        first = next((x for x in a.stdout.splitlines() if re.match(r"\S+:\d+", x)), "")
        detail = first or (
            "format check failed: run 'ruff format .'" if b.returncode else "ruff failed"
        )
        return Result("lint", "FAIL", detail.strip())
    return Result("lint", "PASS", "ruff check + format")


def gate_contracts() -> Result:
    exe = BIN / ("lint-imports.exe" if os.name == "nt" else "lint-imports")
    r = run([str(exe)])
    line = next((x for x in r.stdout.splitlines() if x.startswith("Contracts:")), r.stdout[-200:])
    if r.returncode:
        return Result("architecture", "FAIL", line.strip() or "lint-imports failed")
    return Result("architecture", "PASS", line.strip())


def gate_tests(skip: bool) -> Result:
    if skip:
        return Result("tests", "WARN", "skipped by --skip-tests")
    r = run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider"])
    last = next((x for x in reversed(r.stdout.splitlines()) if "passed" in x or "failed" in x), "")
    return Result(
        "tests", "FAIL" if r.returncode else "PASS", last.strip() or "pytest output empty"
    )


def gate_kb() -> Result:
    r = run([sys.executable, "tools/kb_report.py", "--strict"])
    summary = next((x for x in reversed(r.stdout.splitlines()) if "error(s)" in x), "no summary")
    if r.returncode:
        errs = [x for x in r.stdout.splitlines() if x.startswith("ERROR")][:2]
        return Result("knowledge base", "FAIL", " | ".join(errs) or summary)
    return Result("knowledge base", "PASS", summary.strip())


def gate_synthetic_eval() -> Result:
    fx = ROOT / "tests" / "fixtures"
    env = {**os.environ, "DFP_PLUGIN_DIRS": str(fx / "plugins"), "PYTHONPATH": str(ROOT)}
    r = run(
        [
            sys.executable,
            "eval/run_eval.py",
            "--corpus",
            str(fx / "synthetic"),
            "--truth",
            str(fx / "ground_truth"),
            "--kind",
            "synthetic",
            "--strict-failures",
        ],
        env=env,
    )
    line = next((x for x in reversed(r.stdout.splitlines()) if x.startswith("overall:")), "")
    return Result(
        "synthetic eval",
        "FAIL" if r.returncode else "PASS",
        (line or r.stdout[-200:]).strip() + "  (machinery only, not detection quality)",
    )


def gate_independent_truth(level: str) -> Result:
    n = 0
    tdir = ROOT / "eval" / "ground_truth"
    for f in tdir.glob("*.yaml"):
        d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        if d.get("kind") == "independent" and d.get("labelled_by") and d.get("source"):
            n += 1
    if n >= MIN_INDEPENDENT_FOR_PUBLIC:
        return Result("detection quality", "PASS", f"{n} independently labelled real images")
    msg = (
        f"{n} independently labelled real image(s); need {MIN_INDEPENDENT_FOR_PUBLIC} to "
        "claim measured detection quality. Detection quality is UNVERIFIED."
    )
    return Result("detection quality", "FAIL" if level == "public" else "WARN", msg)


def gate_security_scan() -> Result:
    bad: list[str] = []
    for p in (ROOT / "src").rglob("*.py"):
        text = p.read_text(encoding="utf-8", errors="ignore")
        rel = p.relative_to(ROOT)
        if re.search(r"""host\s*=\s*["']0\.0\.0\.0["']""", text):
            bad.append(f"{rel}: binds 0.0.0.0")
        if re.search(r"(?<![\w.])(eval|exec)\(", text):
            bad.append(f"{rel}: eval/exec")
        if "shell=True" in text:
            bad.append(f"{rel}: shell=True")
    return Result(
        "security scan",
        "FAIL" if bad else "PASS",
        "; ".join(bad[:3]) or "no 0.0.0.0/eval/shell=True",
    )


def gate_export() -> Result:
    r = run([sys.executable, "tools/export_zip.py"])
    out = sorted((ROOT / "exports").glob("dfp-export-*.zip"), key=lambda p: p.stat().st_mtime)
    if r.returncode or not out:
        return Result("export", "FAIL", (r.stderr or r.stdout)[-160:])
    z = out[-1]
    try:
        with zipfile.ZipFile(z) as zf:
            names = zf.namelist()
    finally:
        z.unlink(missing_ok=True)
    leaks = [n for n in names if re.search(r"(\.venv/|/cases/|\.raw$|\.mem$|\.dmp$)", n)]
    return Result(
        "export",
        "FAIL" if leaks else "PASS",
        f"leaks: {leaks[:3]}" if leaks else f"{len(names)} files, no evidence/cases/venv",
    )


def gate_changelog() -> Result:
    ok = (ROOT / "CHANGELOG.md").is_file()
    return Result(
        "changelog", "PASS" if ok else "WARN", "CHANGELOG.md present" if ok else "missing"
    )


def gate_clean_clone() -> Result:
    """Install the COMMITTED tree into a brand-new venv and run the tests: catches anything that
    only exists on your disk (a .gitignore that hides files, a missing __init__.py, ...)."""
    with tempfile.TemporaryDirectory() as tmp:
        clone = Path(tmp) / "clone"
        if run(["git", "clone", "-q", "--local", str(ROOT), str(clone)]).returncode:
            return Result("clean clone", "FAIL", "git clone failed")
        venv = Path(tmp) / "v"
        run([sys.executable, "-m", "venv", str(venv)])
        py = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        inst = run([str(py), "-m", "pip", "install", "-q", ".[dev]"], cwd=clone)
        if inst.returncode:
            return Result("clean clone", "FAIL", "pip install failed: " + inst.stderr[-160:])
        t = run([str(py), "-m", "pytest", "-p", "no:cacheprovider", "-x"], cwd=clone)
        last = next(
            (x for x in reversed(t.stdout.splitlines()) if "passed" in x or "failed" in x), ""
        )
        return Result("clean clone", "FAIL" if t.returncode else "PASS", last.strip())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--level", choices=["initial", "public"], default="initial")
    ap.add_argument("--full", action="store_true", help="also run the clean-clone install test")
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--out", default="release-report.md")
    args = ap.parse_args()

    gates = [
        gate_repo_state,
        gate_state_fresh,
        gate_hygiene,
        gate_lint,
        gate_contracts,
        lambda: gate_tests(args.skip_tests),
        gate_kb,
        gate_synthetic_eval,
        lambda: gate_independent_truth(args.level),
        gate_security_scan,
        gate_export,
        gate_changelog,
    ]
    if args.full:
        gates.append(gate_clean_clone)
    results = []
    for g in gates:
        res = g()
        results.append(res)
        print(f"{res.status:<5} {res.gate:<18} {res.detail}")
    fails = [r for r in results if r.status == "FAIL"]
    warns = [r for r in results if r.status == "WARN"]
    verdict = "NOT READY" if fails else ("READY with warnings" if warns else "READY")
    print(
        f"\n{verdict}: {len(results) - len(fails) - len(warns)} pass, {len(warns)} warn, "
        f"{len(fails)} fail   (level: {args.level})"
    )
    lines = [
        f"# Release check ({args.level}): {verdict}\n",
        "| gate | status | detail |",
        "| --- | --- | --- |",
    ]
    lines += [f"| {r.gate} | {r.status} | {r.detail.replace('|', '/')} |" for r in results]
    (ROOT / args.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
