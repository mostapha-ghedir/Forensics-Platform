-- Filesystem-free space is entirely zero-filled (TRIM honesty, C.5).
SELECT entity_id,
  'filesystem-free space is entirely zero (TRIM or never-written): nothing '
    || 'carvable' AS summary,
  json_object('zero_bytes', size, 'offset', "offset") AS detail
FROM carve_hit
WHERE file_type = 'zero_filled_region' AND validated
