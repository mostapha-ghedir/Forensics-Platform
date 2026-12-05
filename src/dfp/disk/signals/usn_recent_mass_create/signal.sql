WITH w AS (
  SELECT *, count(*) OVER (ORDER BY timestamp RANGE INTERVAL 10 MINUTE PRECEDING) c
  FROM usn_record WHERE reason_names LIKE '%FILE_CREATE%'
)
SELECT entity_id, 'mass file creation burst (' || c || ' in 10m)' AS summary,
  json_object('name', name, 'timestamp', timestamp, 'count', c) AS detail
FROM w WHERE c >= 50
