WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn
  FROM event_record WHERE event_id = 4698
)
SELECT entity_id,
  'scheduled task created (event 4698)' AS summary,
  detail AS detail
FROM live WHERE rn = 1
