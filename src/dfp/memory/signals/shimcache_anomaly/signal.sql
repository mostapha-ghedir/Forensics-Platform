-- Process whose image_path appears in ShimCache AND runs from a user-writable location.
-- ShimCache records every executed binary path; a running process whose path is in
-- Temp/AppData and also appears in ShimCache confirms prior execution from that location.
-- Joining on lower(image_path) = lower(path) links the shimcache record to the live process.
SELECT p.entity_id AS entity_id,
       'shimcache: process image in writable path: ' || p.image_path AS summary,
       json_object('process', p.name, 'pid', p.pid, 'image_path', p.image_path,
                   'shim_path', s.path, 'executed', s.executed) AS detail
FROM process p
JOIN shimcache s ON lower(s.path) = lower(p.image_path)
WHERE p.entity_id IS NOT NULL
  AND p.image_path IS NOT NULL
  AND (
       lower(p.image_path) LIKE '%\temp\%'
    OR lower(p.image_path) LIKE '%\tmp\%'
    OR lower(p.image_path) LIKE '%\appdata\%'
    OR lower(p.image_path) LIKE '%\users\public\%'
    OR lower(p.image_path) LIKE '%\programdata\%'
  )
  AND lower(p.image_path) NOT LIKE '%\windows\%'
