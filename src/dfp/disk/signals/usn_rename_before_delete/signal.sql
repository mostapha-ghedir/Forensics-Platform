WITH ops AS (
  SELECT *, lag(reason_names) OVER (PARTITION BY lower(name) ORDER BY timestamp) prev
  FROM usn_record
)
SELECT entity_id, 'renamed then deleted: ' || name AS summary,
  json_object('name', name, 'timestamp', timestamp, 'reason_names', reason_names) AS detail
FROM ops
WHERE reason_names LIKE '%FILE_DELETE%' AND prev LIKE '%RENAME_NEW_NAME%'
  AND timestamp - (SELECT max(timestamp) FROM usn_record) > INTERVAL '-1 DAY'
