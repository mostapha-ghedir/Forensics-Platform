WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn
  FROM event_record WHERE event_id = 4624
)
SELECT entity_id,
  'after-hours logon (type ' ||
  coalesce(json_extract_string(detail, '$.event.LogonType'),
           json_extract_string(detail, '$.LogonType'), '?') || ')' AS summary,
  detail AS detail
FROM live
WHERE rn = 1
  AND (hour(time) >= 22 OR hour(time) < 6)
  AND (coalesce(json_extract_string(detail, '$.event.LogonType'),
                json_extract_string(detail, '$.LogonType')) IN ('2', '10'))
