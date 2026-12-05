WITH ops AS (
  SELECT *, lag(reason_names) OVER (PARTITION BY lower(name) ORDER BY timestamp) prev
  FROM usn_record
)
SELECT entity_id, 'truncated then rewritten: ' || name AS summary,
  json_object('name', name, 'timestamp', timestamp, 'reason_names', reason_names) AS
  detail
FROM ops
WHERE reason_names LIKE '%DATA_EXTEND%' AND prev LIKE '%DATA_TRUNCATE%'
