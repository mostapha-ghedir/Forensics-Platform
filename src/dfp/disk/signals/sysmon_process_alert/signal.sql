WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn
  FROM event_record WHERE channel LIKE '%Sysmon%' AND event_id IN (255, 261)
)
SELECT entity_id,
  'Sysmon operational failure (event ' || event_id || ')' AS summary,
  detail AS detail
FROM live WHERE rn = 1
