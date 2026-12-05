WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn FROM event_record WHERE event_id = 4719
)
SELECT entity_id, 'audit policy changed (4719)' AS summary, detail AS detail
FROM live WHERE rn = 1
