WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn
  FROM event_record WHERE event_id = 4648
)
SELECT entity_id,
  'explicit-credential logon (4648)' AS summary,
  detail AS detail
FROM live WHERE rn = 1
