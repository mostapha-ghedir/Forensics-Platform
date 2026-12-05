-- Deletion burst: 5 FILE_DELETE USN records within a 5-minute window.
WITH dels AS (
  SELECT entity_id, name, timestamp AS t
  FROM usn_record
  WHERE reason_names LIKE '%FILE_DELETE%' AND timestamp IS NOT NULL
), w AS (
  SELECT entity_id, name, t,
         lead(t, 4) OVER (ORDER BY t) AS t5
  FROM dels
)
SELECT entity_id,
  'USN deletion burst (5+ deletes in 5 minutes) around ' || CAST(t AS VARCHAR) AS summary,
  json_object('name', name, 'time', t, 'window_end', t5) AS detail
FROM w
WHERE t5 IS NOT NULL AND t5 <= t + INTERVAL 5 MINUTE
