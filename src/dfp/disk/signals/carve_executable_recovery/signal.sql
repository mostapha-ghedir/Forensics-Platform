SELECT entity_id, 'deleted executable content recovered at ' || "offset" AS summary,
  json_object('file_type', file_type, 'size', size, 'recovery_status', recovery_status,
              'validated', validated, 'sha256', sha256) AS detail
FROM carve_hit
WHERE validated = TRUE
  AND (regexp_matches(lower(file_type), 'pe|exe|mft_recovered|fat_recovered|exfat_recovered'))
