"""The fusion pack: signals and hypotheses joining memory and disk artifacts.

No Python-level imports between packs (invariant: memory/disk know nothing
about each other): fusion works purely at the SQL layer, where a signal sees
every registered artifact table regardless of origin. The pipeline feeds it a
merged view of all evidences via `analyze_fusion` (ADR-0033).
"""
