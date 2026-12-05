SELECT f.entity_id, 'executable content behind a non-executable extension: ' || f.path AS
  summary,
  json_object('path', f.path, 'extension', f.extension, 'sha256', c.sha256) AS detail
FROM file_record f
JOIN carve_hit c ON c.validated = TRUE
  AND regexp_matches(lower(c.file_type), 'mft_recovered|fat_recovered|exfat_recovered')
WHERE f.snapshot_id IS NULL
  AND lower(coalesce(f.extension, '')) NOT IN
    ('exe','dll','scr','sys','com','bat','cmd','ps1','vbs','js','jar','hta','msi','cpl','pif')
  AND regexp_matches(lower(coalesce(f.extension, '')), '^(txt|jpg|jpeg|png|pdf|docx?|xlsx?|zip)$')
