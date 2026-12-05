-- Lateral movement: RDP logon (4624 LogonType 10) or explicit
-- credentials (4648) with remote address evidence (ADR-0036 EventData).
WITH live_events AS (
  -- keep live rows; a historical (VSS) copy only when the live log no
  -- longer carries that (channel, record_id) — same event counted once
  SELECT e.* FROM event_record e
  WHERE e.snapshot_id IS NULL
     OR NOT EXISTS (
       SELECT 1 FROM event_record l
       WHERE l.snapshot_id IS NULL
         AND l.channel IS NOT DISTINCT FROM e.channel
         AND l.record_id IS NOT DISTINCT FROM e.record_id
     )
)
SELECT entity_id,
       CASE WHEN event_id = 4648
         THEN 'explicit credentials used for remote logon (4648)'
         ELSE 'RDP logon from remote host (4624 LogonType 10)' END AS summary,
       json_object('event_id', event_id, 'time', time,
                   'target_user', json_extract_string(detail, '$."event.TargetUserName"'),
                   'remote_host', json_extract_string(detail, '$."event.WorkstationName"'),
                   'ip', json_extract_string(detail, '$."event.IpAddress"'),
                   'server', json_extract_string(detail, '$."event.TargetServerName"'),
                   'computer', computer) AS detail
FROM live_events
WHERE lower(channel) = 'security'
  AND (event_id = 4648
       OR (event_id = 4624
           AND json_extract_string(detail, '$."event.LogonType"') = '10'))
