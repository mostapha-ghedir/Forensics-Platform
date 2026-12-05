# dfp — Digital Forensics Platform

Open-source **digital forensics platform for Windows**. It analyses ONE evidence item deeply
(memory image first; disk is a second pack) and explains every conclusion with a traceable
evidence chain.

**Status: v0.2 — real-image validated (memory). Disk pack v0.6.0 (schema v0.12.0): case-validated** (35
extractor modules producing 35 artifact types incl. USN journal, MFT deep-dive with $LogFile/$Secure,
prefetch, recycle bin, tasks, LNK/jump lists, VSS snapshots with divergence, SRUM, registry with
Amcache/ShimCache/UserAssist decoding, ESE (SRUM/WebCache/BITS/search index), FAT/exFAT deleted-entry
recovery, WMI subscriptions, SAM accounts, firewall/WER/PSReadLine/shell histories, reparse points,
pagefile strings, carving incl. free clusters, and BitLocker unlock via clear key, supplied FVEK or
recovery password; 162 disk signals and 65 disk hypotheses with 578 YAML cases; see
`docs/adr/ADR-0038..0043`, `docs/agent/STATE.md` and `CHANGELOG.md`). The full pipeline is implemented
and tested on synthetic fixtures and on real memory images (MemLabs Labs 0–6, Volatility Challenge).

```
evidence (read-only, by path)
  -> artifacts (immutable Parquet)
  -> entity/relation graph
  -> signals (declarative SQL)
  -> reasoner (hypotheses + evidence accumulation + targeted verification)
  -> findings
  -> reports (HTML EN/AR, ATT&CK Navigator)
```

Every layer is derived from the one before it and can be rebuilt from evidence + code.

---

## Quick Start (Windows)

```
run.bat
```

That single command:

1. Checks for Python 3.12+
2. Creates a virtual environment (`venv/`)
3. Installs dependencies (core, volatility3, disk parsers, dev tools; `yara-python` if C++ build tools are present)
4. Runs the self-check (`doctor`)
5. Runs the test suite
6. Creates an empty workspace case
7. Starts the web UI and opens your browser

**Options:**

| Flag | Effect |
| --- | --- |
| `--skip-tests` | Skip the test suite (faster startup) |
| `--no-browser` | Do not open the browser automatically |
| `--port N` | Web UI port (default `8765`) |
| `--case DIR` | Workspace case directory (default `cases\workspace`) |
| `--reinstall` | Force-recreate the virtual environment |
| `--help`, `/?` | Show help |

The launcher is a single self-contained file. If `yara-python` fails to build (no MS C++ Build
Tools), it falls back gracefully to `.[dev,volatility,disk]` and YARA-based signals report `skipped`.

### Manual setup (any OS)

```
pip install -e ".[dev]"          # core + test tooling
pip install -e ".[dev,disk]"     # add the disk pack's parsers (pytsk3, regipy, ...)
pytest ; ruff check . ; lint-imports
dfp case init ./cases/x --name x
dfp serve
```

Requires Python >= 3.12.

---

## What it does

1. **Evidence ingestion** — Add memory images by path. Evidence is **never** uploaded or copied;
   it is read-only and must live outside the case folder.
2. **Extraction** — 24+ Volatility 3 extractors plus the disk pack: partitions, file listings
   incl. deleted, registry hives (Amcache/ShimCache/UserAssist/ShellBag decoding), EVTX, MFT
   deep-dive (data runs, $LogFile, $Secure, ADS, reparse points, object ids), USN journal,
   prefetch, recycle bin, scheduled tasks, services, unified timeline, shortcuts/jump lists,
   VSS snapshots with block-level divergence, SRUM, ESE databases (WebCache, BITS, search
   index), FAT/exFAT deleted-entry recovery, WMI subscriptions, SAM accounts, device/mount
   history, MRU lists, firewall/WER/PSReadLine and shell histories, cloud-sync inventory,
   pagefile strings, strings, carving incl. free clusters, known-file filtering, and BitLocker
   unlock via clear key / supplied FVEK / recovery password — all in **isolated processes**
   (triage + deep tiers).
   Heavy engines (Volatility 3, MemProcFS, future Rust) stay behind the extractor contract.
3. **Artifacts** — Immutable Parquet files, each row carrying full provenance
   (`evidence_key`, extractor id + version, `run_id`, source reference).
4. **Graph** — Entity/relation graph (processes, connections, handles, memory regions).
5. **Signals** — 300+ declarative SQL signals (162 disk, 137 memory, 7 fusion) with ATT&CK
   mappings, confidence scores, and lifecycle fields. Each ships with >=1 positive and >=1
   negative test case.
6. **Reasoner** — Hypothesis evaluation with evidence accumulation, clustering, and targeted
   verification (only the checks that would change the verdict).
7. **Findings** — Ranked findings with evidence chains, benign explanations, and ATT&CK techniques.
8. **Reports** — HTML reports (English + Arabic RTL) and an ATT&CK Navigator layer export.

### Web UI

A single-page app (vanilla JS, no frameworks, strict CSP) with five views:

- **Overview** — case stats, evidence list, latest findings
- **Findings** — filter by severity + search, with evidence-chain tables
- **Process Graph** — interactive SVG force-directed graph (zoom/pan + node detail)
- **Artifacts** — type selector + paginated table of every extracted artifact row
- **Custody** — immutable custody log

---

## Architecture

```
src/dfp/
  core/      shared core: case/, schema/, store/, plugins/, graph/, signals/,
             reasoner/, runner.py, scheduler.py, pipeline.py
  memory/    memory & live-response pack: extractors, normalizers, signals,
             hypotheses, baselines
  disk/      disk pack (owned by another maintainer; same shape as memory/)
  api/       thin read/control HTTP layer + web UI
  cli/       command line interface
  agent/     live-acquisition agent (elevated, separate, minimal deps)
  reports/   report templates and exporters
tests/       mirrors src/
eval/        evaluation harness (corpus manifest, ground truth, run_eval)
tools/       dev scripts (doctor, calibrate_weights, release_check, kb_report, ...)
```

### Enforced contracts

- `dfp.core` imports **no** domain pack or front end.
- `dfp.memory` and `dfp.disk` never import each other.
- `dfp.api` never imports a domain pack.

CI runs `lint-imports` (currently **3 contracts kept, 0 broken**).

### Invariants (never violated)

1. Evidence is read-only and referenced by path; it lives outside the case folder.
2. Everything derived is rebuildable from evidence + code (except the custody log and analyst
   decisions).
3. Every artifact row and every finding carries provenance.
4. Contracts change deliberately: bump the schema/manifest version, add an ADR, update tests.
5. Single DuckDB writer — only the control process writes `analysis.duckdb`; workers write Parquet.
6. Artifacts are immutable; a new extractor version/params produces a new cache key.
7. Text from evidence is untrusted: never `eval`/`exec`, never string-built SQL, always escaped in UI.
8. Time is UTC with recorded source precision; process identity is never PID alone.
9. Every signal/hypothesis ships >=1 positive and >=1 negative test; ATT&CK refs pin `attack_version`.
10. Boundaries are enforced by `lint-imports`.
11. No real evidence in git or tests — tests use synthetic stand-ins.
12. New runtime dependency => ADR first.
13. No knowledge without a source; unsourced rules stay `draft`.
14. No ground truth from this tool's own output; no weight tuning on <10 independently labelled images.
15. Real-shape tests: a detection needs a real-tool-shaped fixture plus a clean-system negative.
16. Guards are not negotiable (no `--no-verify`, no loosened lint/contracts/hooks, never work on `main`).

---

## Repository layout

```
run.bat                 one-command launcher (setup + self-check + tests + web UI)
pyproject.toml          package + deps + import-linter contracts
src/dfp/                the platform (see Architecture)
tests/                  pytest suite + fixtures (synthetic + real-shape)
eval/                   evaluation harness: corpus manifest, ground truth, scoring
tools/                  doctor, calibrate_weights, release_check, kb_report, ...
README.md               this file (the only published documentation)
```

Agent/contributor working notes (architecture deep-dives, ADRs, learnings, task briefs) are kept
**local** and are intentionally **not** part of the published repository.

---

## Development

```
pytest                              # full test suite
ruff check . && ruff format .       # lint + format
lint-imports                        # architecture contracts (must show 0 broken)
python tools/doctor.py              # environment report
python tools/release_check.py       # release gate (add --full for the full sweep)
```

**Definition of done:** tests pass, `ruff` clean, `lint-imports` clean.

Adding a signal or hypothesis: copy an existing folder under
`src/dfp/memory/signals|hypotheses`, write the manifest + SQL/YAML, and add a positive and a
negative case file — the suite picks it up automatically.

---

## Evaluation & calibration

`eval/` holds the corpus manifest and per-image ground truth. Weight calibration
(`tools/calibrate_weights.py`) **refuses** to run on fewer than 10 independently labelled images
(invariant 14) and never uses the tool's own output as ground truth.

---

## License

TBD.

## Contributing

All code, comments, and commit messages must be in **English**. Maintainers speak Arabic; reports
and the UI support Arabic (RTL) and English.