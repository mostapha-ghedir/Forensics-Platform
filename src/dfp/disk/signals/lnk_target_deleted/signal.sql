SELECT l.entity_id, 'shortcut target no longer on disk: ' || l.target_path AS summary,
  json_object('target_path', l.target_path, 'target_size', l.target_size,
              'machine_id', l.machine_id) AS detail
FROM lnk_entry l
WHERE l.target_path IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM file_record f
    WHERE f.snapshot_id IS NULL
      AND replace(lower(f.path), 'c:', '') = replace(lower(l.target_path), 'c:', ''))
