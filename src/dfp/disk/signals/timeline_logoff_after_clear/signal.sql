WITH clear AS (
  SELECT entity_id, time FROM timeline_event WHERE event_kind = 'log_cleared' AND time IS NOT NULL
),
sess AS (
  SELECT time, summary FROM timeline_event
  WHERE event_kind IN ('event', 'process_created', 'logon_success') AND time IS NOT NULL
)
SELECT clear.entity_id, 'log cleared near end of activity' AS summary,
  json_object('clear_time', clear.time, 'last_other', sess.time) AS detail
FROM clear JOIN sess ON sess.time > clear.time
  AND sess.time <= clear.time + INTERVAL 30 MINUTE
