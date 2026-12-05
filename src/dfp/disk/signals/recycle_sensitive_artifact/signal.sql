-- Credential dump artifact deleted via the Recycle Bin.
SELECT entity_id,
  'credential dump artifact in Recycle Bin: ' || original_path AS summary,
  json_object('original_path', original_path, 'file_size', file_size,
              'deleted_time', deleted_time) AS detail
FROM recycle_item
WHERE lower(original_path) LIKE '%lsass%dmp%'
   OR lower(original_path) LIKE '%ntds.dit%'
   OR lower(original_path) LIKE '%sam.save%'
   OR lower(original_path) LIKE '%security.save%'
   OR lower(original_path) LIKE '%system.save%'
