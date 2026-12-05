# Changelog

## 0.6.0 — disk pack breadth wave (schema v0.12.0, ADR-0043)

- 35 extractor modules (15 new): PSReadLine history + transcripts, WER
  reports + minidump module lists, BITS qmgr.db jobs (ESE), Windows.edb
  search entries, USBSTOR/MountedDevices/MountPoints2/setupapi device
  history, typed MRU families, WMI event subscriptions, SAM accounts
  (F-value timestamps at RegRipper-verified offsets; no secrets
  extracted), cloud-sync client inventory, pagefile/swap string
  evidence, raw FAT/exFAT deleted-entry recovery (_fat.py), firewall
  logs, NTFS reparse points + object ids (attribute-list following),
  IE WebCache history, bash/zsh/WSL histories.
- Schema 0.12.0: 12 new disk artifact types, additive, memory untouched.
- Registry v0.4.0 (LSA/RDP/firewall/WDigest/timezone/Defender/control-set
  keys, policy-Run, screensaver ASEP; bam_entry version stamp fixed),
  timeline v0.3.0 (+13 sources, dependency wiring for the new pack).
- Detection KB: 162 signals / 65 hypotheses / 578 YAML cases (from
  32/8/80); level-2 correlation signals (download->exec, exec->delete,
  archive->USB, clear-then-exit); hypotheses follow verified relation
  semantics (same-row anchors, honest corroboration).
- Baselines: 18 new benign-explanation rules for the new artifacts.
- tools/eval_disk_metrics.py: extraction-metrics measurement (coverage,
  quality, recovery honesty); detection-quality scoring stays gated on
  the ≥10 labelled real-images invariant.
- run.bat: the launcher now installs the new `disk` dependency group
  (pytsk3, regipy, python-evtx, libewf-python, olefile) in the primary
  and fallback install paths — previously only `.[dev,volatility,yara]`,
  so the disk pack's parsers were missing after a clean launcher setup.
- README.md / REVIEW.md: release-consistency refresh (disk v0.6.0 status,
  extraction families, signal/hypothesis/case counts, dated addendum on
  the v0.1 review snapshot).

## 0.5.1 — detection-quality + fixture-format fixes (ADR-0042)

- Signals hardened against historical (VSS) rows: current-state signals
  read live rows only (snapshot_id IS NULL); point-in-time event signals
  use live-preferred dedup by (channel, record_id) — the same event counts
  once whether it survives in the live log, the snapshot view, or both.
  snapshot_id added to service_entry and bam_entry.
- ESE round-trip REALLY validated: fixed the fixture writer encoding the
  stale fixed-loop name/coltype for variable columns, and the reader
  reading the tagged entry's identifier half instead of its offset half
  (every tagged text value was shifted by one flags byte). New
  verify_checksums() implements the documented header/page checksum
  algorithms; tampering is detected; regression test added.
- FAT fixture builder: short-name generation strips spaces before
  truncating ("user data" -> USERDA~1, not the invalid "USER D~1" that TSK
  silently drops, vanishing deep subtrees).
- tools/: calibrate_weights.py crashed on an undefined PluginKind import;
  sigma_to_signal.py captured a loop variable in a lambda (B023); both
  fixed. src/, eval/, tools/ fully ruff-clean.

## 0.5.0 — disk pack v0.5 (schema v0.11.0)

Deep-NTFS + ESE part 1 (ADR-0038/0039) and part 2 (ADR-0041):

- KFF hash integrity: streaming hashes, explicit completeness columns;
  partial digests are never classified against the hash set.
- Deep NTFS engine + disk.mft v0.3.0: USA fixups, data runs, sequence
  numbers, deleted-file recovery with evidence-based status
  (complete/partial/metadata-only), ADS rows, $LogFile transaction rows
  with recovered file names, $I30 slack rows, $Secure rows with decoded
  SIDs; disk.carve v0.4.0 carves NTFS-unallocated space via $Bitmap with
  structure-validated PE/PDF/OLE/SQLite/RTF signatures + recovery status.
- ESE engine (_ese.py) + disk.srum v0.3.0: real b-tree decoding — actual
  SRUM usage rows (typed columns only when the real column names exist);
  round-trip validated against tools/ese_fixture.py.
- VSS historical reconstruction (ADR-0040/0041): SnapshotView (read-only
  copy-on-write image), historical file listing, historical hives + event
  logs decoded through the view, live-vs-historical diff with counts;
  every historical row carries snapshot_id.
- LZXPRESS Huffman (MS-XCA) engine + MAM container: Win10 prefetch
  decompression end-to-end, last-8 run times, referenced-file strings
  (libscca layout).
- Registry v0.3.0: Amcache per-entry decoding (Win10 inventory + Win8
  CECE records with SHA-1s), Shellbags (BagMRU walk, volume/folder/file/
  network items), Winlogon/Userinit, HKCU RDP saved sessions, HKCU COM
  CLSID overrides, DAM alongside BAM.
- disk.browser v0.1.0: Chromium (Chrome/Edge) + Firefox history/visits/
  downloads/search terms incl. WAL recovery.
- disk.evtx v0.3.0: damaged-chunk tolerance + orphaned record recovery.
- New signals: disk.eventlog_record_gap, disk.executed_then_deleted
  (prefetch x USN correlation); timeline covers browser activity, every
  prefetch run time, amcache and shellbag events.
- eval/run_eval.py: full-pipeline evaluation harness with the ground-truth
  guard and labelled-ids scoring (9 previously-skipped tests now pass).
- Schema v0.11.0: new artifact types amcache_entry, shellbag_entry,
  browser_history, ntfs_log_record, ntfs_security; file_record.snapshot_id
  (also on registry_value/event_record/amcache/shellbag rows);
  carve_hit.recovery_status; srum_entry decoded usage columns;
  prefetch_entry run_times/referenced_files/compressed.

## 0.5.0 — disk pack v0.5 part 1 (schema v0.11.0)

- Hash integrity (ADR-0038): `file_data_hash` rows now carry
  `hash_algorithm`, `bytes_hashed`, `file_size`, `hash_complete` and
  `truncation_reason`; hashing is streamed in bounded chunks and a
  partial-content digest is NEVER compared against the hash set
  (`kff_status='unverifiable_partial'`) — the 128 MiB KFF truncation can no
  longer masquerade as a complete-file classification.
- Deep NTFS engine (`_ntfs.py`): structure-aware parsers with USA fixup for
  any geometry — MFT records (sequence numbers, base records, attribute
  lists, multiple $FILE_NAME), resident + non-resident attributes with data
  runs, $Bitmap (free-run enumeration), $LogFile (RSTR/RCRD pages + named
  redo/undo operations), $I30 (INDEX_ROOT/ALLOCATION incl. slack entries),
  $Secure $SDS.
- `disk.mft` v0.3.0: deleted-file recovery by data runs with evidence-based
  status (complete = clusters still free; partial = clusters reallocated
  since deletion; metadata-only), ADS rows, $LogFile transaction rows with
  recovered file names, $I30 slack rows (explicitly metadata-only), $Secure
  rows with decoded owner/group SIDs. New artifacts `ntfs_log_record`,
  `ntfs_security`.
- `disk.carve` v0.4.0: the documented NTFS-unallocated gap is closed —
  the $MFT is located from the boot sector, record 6's runlist gives the
  $Bitmap and free runs become carve regions. New structure-validated
  signatures: PE, PDF, OLE2, SQLite, RTF; every carve row states
  `recovery_status` (complete/fragment).
- ESE engine (`_ese.py`, ADR-0039): a pure-Python, bounded EDB reader —
  page geometry, page tags (both formats), B+-tree walking, the MSysObjects
  catalog, column definitions, records (fixed/variable/tagged) and long
  values. Validated by round-trip against a real-format EDB writer
  (tools/ese_fixture.py).
- `disk.srum` v0.3.0: SRUM tables decode into ACTUAL usage rows
  (app id, user id, timestamps, bytes sent/received, energy, disk bytes —
  only when the real column names exist); all decoded columns are preserved
  as JSON in the note. Damaged databases fall back to the honest inventory
  rows.
- Synthetic NTFS volume (tools/ntfs_fixture.py): a structurally real NTFS
  volume (valid BPB, fixups, runs, real $Bitmap, $LogFile transactions,
  INDX slack, $Secure descriptors, $Extend/$UsnJrnl) that pytsk3 opens and
  walks — added as the fourth partition of the synthetic disk case, so the
  whole pipeline exercises deep NTFS end-to-end (23 e2e disk tests, no
  skips).
- Schema v0.11.0 (ADR-0038): new artifact types
  `amcache_entry`/`shellbag_entry`/`browser_history` are REGISTERED for the
  next stages (extractors not yet shipped); `file_record.snapshot_id`,
  `carve_hit.recovery_status` and the decoded `srum_entry` columns land now.

## 0.4.0 — disk pack v0.4 (schema v0.10.0)

- Registry deep-dives (ADR-0036): typed `service_entry` (name, image path,
  start type per control set) and `bam_entry` (per-SID execution history:
  the value NAME is the executable path); ShimCache decoded through the
  Mandiant parser shipped by regipy and UserAssist (ROT13 names, run counts)
  as decoded `registry_value` rows. New flat/recursive coverage: AppInit /
  AppCert, IFEO (recursive), PowerShell execution + script-block-logging
  policy, MountedDevices, USBSTOR device instances, MUICache, WordWheelQuery,
  RecentDocs, ComDlg32 MRUs, PuTTY / WinSCP saved sessions. Real-hive shape
  compatibility: both the prefixed and unprefixed root layouts are read.
- NTFS alternate data streams: `file_record.ads_name` is now populated by
  `disk.tsk_files` (stream names split off combined entries) and `disk.mft`
  (named resident $DATA on unallocated records, content recovered to
  carve_hit); the `disk.ads_executable` signal reads it (T1564.004).
- EVTX EventData: `event_record.detail` now carries the EventData
  name/value pairs (lateral-movement and account signals read structured
  fields, not free text).
- New signals: `disk.ads_executable`, `disk.ifeo_persistence`,
  `disk.lateral_movement_logon` (4624 LogonType 10 / 4648),
  `disk.account_creation` (4720), `disk.shimcache_executed`,
  `disk.userassist_tool`, `disk.carved_credentials`,
  `disk.deleted_tool_artifacts` (first-char-wipe tolerant: FAT deletion
  wipes the first character of the name), `fusion.fvek_unlocked_volume` +
  hypothesis `fusion.encrypted_disk_unlocked`.
- Carving (ADR-0036): gzip (deflate-decompressed to its exact end), 7z
  (header-declared next header), RAR4 (block-chain walk to ENDARC incl.
  LONG_BLOCK pack data) and Keepass KDBX (version-validated, capped).
- Fusion graph (plan F.0/F.4): file nodes plus `executed_from` (process
  image path <-> file), `read` / `wrote` (open file handles by granted
  access); `fusion.running_deleted_binary` now binds its open-handle role
  through a `read` edge relation.
- Fixes: scheduler cycle guard (a provider that requires an artifact it
  also provides - e.g. bitlocker_unlock vs bitlocker_state - could recurse
  forever when nothing was registered); `disk.image_info` now registers an
  EMPTY `bitlocker_state` when no FVE volumes exist, so every consumer
  stops re-requesting (and re-running) the triage scan; regipy value reads
  use trim_values=False (REG_BINARY was hex-ENCODED and truncated to 128
  bytes before).
- Reports: the HTML report (EN/AR) carries a Disk evidence section -
  volumes with file/deleted counts, USN deletion window, BitLocker status,
  KFF stats, carve stats per type.
- Tools: `tools/import_nsrl.py` (NSRL RDS 3.x sqlite + NSRLFile.txt CSV ->
  dfp hash-set, with optional known-bad merge); fixture generator `--corpus
  N` mode (benign / staging+dropper / cover-up scenarios, >=10 labelled
  images with authored ground truth for calibrate_weights); calibrate_weights
  gains `--kind disk`.
- Optional plaso bridge (ADR-0037): `disk.plaso` shells out to
  log2timeline/psort, maps selected data types into `timeline_event`, and
  is an honest ExtractorSkipped when the tools are missing.


## 0.3.0 — disk pack v0.3 (schema v0.9.0)

- New extractors: `disk.lnk` (Windows shortcuts: target path, times and
  machine id survive deletion of the target), `disk.jumplists`
  (automatic/custom destinations: DestList entries + embedded LNK streams),
  `disk.vss` (shadow-copy enumeration from the VSS catalog plus
  copy-on-write block divergence with old/new hashes), `disk.srum`
  (ESE header + SRUM table inventory).
- New artifact types (schema v0.9.0, ADR-0035): `lnk_entry`,
  `jumplist_entry`, `srum_entry`, `vss_snapshot`; `bitlocker_state` gains
  a `protector` column.
- BitLocker: `disk.bitlocker_unlock` v0.2.0 parses the real FVE metadata
  (libbde spec) — three unlock paths: the metadata clear key (no
  credentials needed; `disk.bitlocker_clear_key` signal), the supplied FVEK
  (memory+disk fusion handoff), and the recovery password (stretch-key
  derivation). Locked partitions no longer abort the extractor.
- New signals: `disk.lnk_suspicious_target`,
  `disk.snapshot_divergence`, `disk.bitlocker_clear_key` (positive+negative
  cases each).
- New baselines: Program-Files shortcut targets, document jump-list
  destinations. Hypotheses gain optional LNK/divergence roles
  (credential_dumping, persistence_installed, defense_tampering).
- Timeline: `shortcut_target_*`, `app_usage` and `snapshot_created` events.
- Dependencies: `olefile` added to the `disk` extra.
- Fixture generator: spec-conformant LNK, OLECF jump lists, SRUM ESE
  database, VSS catalog/store (snapshot predating the hidden SAM account)
  and real-BDE BitLocker partitions (clear-key + recovery-password).

## 0.2.0 — disk pack upgrade (schema v0.8.0)

- Fixed: disk baseline pack never loaded (broken YAML quoting in
  `baseline.disk_installer_appdata` swallowed `rationale` and `extension`).
- Fixed: `libewf-python` missing from the `disk` extra — E01 evidence failed
  `disk.image_info` on a fresh install; E01 detection without pyewf is now an
  honest `ExtractorSkipped`.
- Fixed: FAT free-cluster carving arithmetic (regions were computed from the
  boot sector instead of the data area), ZIP carving (the 22-byte EOCD
  structure), and duplicate volume-gap/volume-slack regions.
- Fixed: scheduler dependency resolution read only the first provider's
  parquet when several extractors provide the same artifact type.
- Fixed: `dfp fusion` CLI subcommand was dead code (never registered).
- Fixed: `tests/disk` e2e tests were skipped with a wiring excuse; the
  fusion test's evidence registration was also broken.
- Architecture: deep-analysis cold start (`hypothesis.cold_start`) — disk
  hypotheses request their prerequisite artifacts when no role signal can
  fire yet; `disk.tsk_files` promoted to triage (file listing is triage-level
  per the disk plan).
- New extractors: `disk.usnjrnl` (USN change journal, deletion forensics),
  `disk.prefetch` (SCCA execution evidence), `disk.recycle` ($I metadata),
  `disk.tasks` (Task Scheduler XML), `disk.timeline` (unified timeline),
  `disk.bitlocker_unlock` (AES-XTS volume unlock with a supplied FVEK —
  the memory+disk fusion handoff).
- New artifact types (schema v0.8.0, ADR-0034): `usn_record`,
  `prefetch_entry`, `recycle_item`, `task_entry`, `timeline_event`.
- New signals: USN deletion burst, forensic-tool prefetch, sensitive recycle
  artifacts, suspicious task actions, credential dump artifacts, shadow-copy
  deletion, TRIM zeroed unallocated space (draft).
- New hypotheses: `disk.ransomware_prep`, `disk.credential_dumping`,
  `disk.task_persistence`, `fusion.anti_forensics_execution`,
  `fusion.credential_dumping`.
- New fusion signals: `fusion.usn_delete_while_running`,
  `fusion.handle_deleted_file`, `fusion.cred_dump_pairing`.
- New baselines: vendor prefetch binaries, Windows-path task actions.
- API: the timeline view now serves disk `timeline_event` artifacts.

## 0.1.0 — memory pack (schema v0.6.0), disk pack foundation (v0.7.0)

Initial public state: memory pack validated on real images (MemLabs 0-6,
Volatility Challenge); disk pack foundation with 8 extractors, 12 signals,
5 hypotheses (ADR-0031..0033).
