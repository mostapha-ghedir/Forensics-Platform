WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn FROM event_record WHERE event_id = 4740
)
SELECT entity_id, 'account locked out (4740)' AS summary, detail AS detail
FROM live WHERE rn = 1
