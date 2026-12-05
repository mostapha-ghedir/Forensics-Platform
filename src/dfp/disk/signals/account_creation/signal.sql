-- Account creation (4720) with the created account name in EventData.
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
       'account created: ' ||
         coalesce(json_extract_string(detail, '$."event.TargetUserName"'), '?')
         AS summary,
       json_object('time', time, 'computer', computer,
                   'target_user', json_extract_string(detail, '$."event.TargetUserName"'),
                   'domain', json_extract_string(detail, '$."event.TargetDomainName"')) AS detail
FROM live_events
WHERE event_id = 4720 AND lower(channel) = 'security'
