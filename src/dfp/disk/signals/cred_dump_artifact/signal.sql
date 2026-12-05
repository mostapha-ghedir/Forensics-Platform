-- Credential dump artifact outside its legitimate location.
SELECT entity_id,
  'credential dump artifact on disk: ' || path AS summary,
  json_object('path', path, 'size', size, 'deleted', is_deleted) AS detail
FROM file_record
WHERE lower(path) LIKE '%lsass%.dmp%'
   OR lower(path) LIKE '%ntds.dit%'
   OR lower(path) LIKE '%sam.save%'
   OR lower(path) LIKE '%security.save%'
   OR lower(path) LIKE '%system.save%'
