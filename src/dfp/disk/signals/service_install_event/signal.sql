WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn
  FROM event_record WHERE event_id = 7045
)
SELECT entity_id,
  'new service installed (event 7045)' AS summary,
  detail AS detail
FROM live WHERE rn = 1
