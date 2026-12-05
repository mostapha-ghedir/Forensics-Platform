WITH ordered AS (
  SELECT entity_id, record_id, time, channel,
         lag(record_id) OVER (PARTITION BY channel ORDER BY record_id) prev_id,
         lag(time) OVER (PARTITION BY channel ORDER BY record_id) prev_time
  FROM event_record
  WHERE channel = 'Security'
)
SELECT entity_id,
  'record-id jump ' || prev_id || ' -> ' || record_id || ' in Security' AS summary,
  json_object('prev_id', prev_id, 'record_id', record_id, 'prev_time', prev_time,
              'time', time) AS detail
FROM ordered
WHERE prev_id IS NOT NULL AND record_id - prev_id > 100
