WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn FROM event_record WHERE event_id = 4616
)
SELECT entity_id, 'system time changed (4616)' AS summary, detail AS detail
FROM live WHERE rn = 1
