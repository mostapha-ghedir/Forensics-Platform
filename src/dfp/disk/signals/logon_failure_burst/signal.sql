-- Failed logon burst: the 5th failure arrives within 15 minutes of the 1st.
WITH failures AS (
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
SELECT entity_id, time, computer
    FROM live_events
    WHERE event_id = 4625 AND lower(channel) = 'security' AND time IS NOT NULL
    ORDER BY time
),
windowed AS (
    SELECT entity_id, time, computer,
           LEAD(time, 4) OVER (ORDER BY time) AS fifth_time
    FROM failures
)
SELECT entity_id,
       'failed logon burst: 5 x 4625 within 15 minutes' AS summary,
       json_object('first_time', time, 'fifth_time', fifth_time,
                   'computer', computer) AS detail
FROM windowed
WHERE fifth_time IS NOT NULL
  AND date_diff('minute', time, fifth_time) BETWEEN 0 AND 15
