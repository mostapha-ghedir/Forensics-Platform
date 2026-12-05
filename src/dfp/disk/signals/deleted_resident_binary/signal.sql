-- Executable recovered from an MFT record or unallocated space.
SELECT entity_id,
       'deleted executable recovered (' || file_type || ')' AS summary,
       json_object('file_type', file_type, 'offset', "offset", 'size', size,
                   'sha256', sha256, 'source_region', source_region,
                   'validated', validated) AS detail
FROM carve_hit
WHERE source_region = 'mft_resident' AND validated
