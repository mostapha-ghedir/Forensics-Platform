-- lsass handle in memory + dump artifact on disk: paired evidence.
SELECT f.entity_id AS entity_id,
  'credential dump on disk while memory shows lsass access: ' || f.path AS summary,
  json_object('path', f.path, 'size', f.size) AS detail
FROM file_record f
WHERE (lower(f.path) LIKE '%lsass%.dmp%'
        OR lower(f.path) LIKE '%sam.save%'
        OR lower(f.path) LIKE '%ntds.dit%')
  AND EXISTS (
      SELECT 1 FROM handle h
      WHERE lower(coalesce(h.target_name, '')) LIKE '%lsass%'
  )
