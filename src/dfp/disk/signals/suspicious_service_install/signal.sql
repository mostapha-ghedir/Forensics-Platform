-- New service installed (7045, System channel).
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
       'new service installed: ' || CAST(time AS VARCHAR) AS summary,
       json_object('channel', channel, 'computer', computer, 'time', time,
                   'detail', detail, 'record_id', record_id) AS detail
FROM live_events
WHERE event_id = 7045 AND lower(channel) = 'system'
