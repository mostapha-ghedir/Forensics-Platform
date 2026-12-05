-- Record-id discontinuity within one channel (>100 missing ids).
-- Ids ordered by time; a RESTART (next id smaller) is log rotation, not a gap.
WITH ordered AS (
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
SELECT entity_id, channel, record_id, time,
         lead(record_id) OVER (
           PARTITION BY lower(coalesce(channel, source_ref))
           ORDER BY time, record_id
         ) AS next_id
  FROM live_events
  WHERE record_id IS NOT NULL AND record_id > 0
)
SELECT entity_id,
  'event log record id gap in ' || coalesce(channel, 'unknown channel')
    || ' at ' || CAST(time AS VARCHAR) AS summary,
  json_object('channel', channel, 'record_id', record_id, 'next_id', next_id,
              'missing', next_id - record_id - 1) AS detail
FROM ordered
WHERE next_id > record_id + 101
