-- Credential containers carved from unallocated space.
SELECT entity_id,
       'credential container carved: ' || file_type AS summary,
       json_object('file_type', file_type, 'offset', "offset", 'size', size,
                   'sha256', sha256, 'source_region', source_region,
                   'validated', validated) AS detail
FROM carve_hit
WHERE file_type IN ('kdbx', 'zip', 'gzip', '7z', 'rar')
  AND source_region = 'unallocated'
