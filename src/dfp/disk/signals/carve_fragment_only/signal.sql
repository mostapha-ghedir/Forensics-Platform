SELECT entity_id, 'partial recovery only: ' || file_type || ' at ' || "offset" AS summary,
  json_object('file_type', file_type, 'recovery_status', recovery_status, 'size',
              size) AS detail
FROM carve_hit
WHERE recovery_status IN ('fragment', 'partial')
