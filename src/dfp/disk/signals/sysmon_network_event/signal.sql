WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn FROM event_record
  WHERE channel LIKE '%Sysmon%' AND event_id = 3
)
SELECT entity_id, 'Sysmon recorded a network connection' AS summary, detail AS detail
FROM live WHERE rn = 1
