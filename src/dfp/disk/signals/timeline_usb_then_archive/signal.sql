WITH arch AS (
  SELECT entity_id, time, summary FROM timeline_event
  WHERE event_kind IN ('file_created', 'file_modified')
    AND regexp_matches(lower(summary), '\.(zip|rar|7z|tar|gz)') AND time IS NOT NULL
),
usb AS (
  SELECT time, summary FROM timeline_event
  WHERE event_kind IN ('device_attached', 'folder_accessed') AND time IS NOT NULL
)
SELECT arch.entity_id, 'archive written then removable media seen' AS summary,
  json_object('archive', arch.summary, 'usb_time', usb.time, 'usb', usb.summary) AS detail
FROM arch JOIN usb ON usb.time >= arch.time
  AND usb.time <= arch.time + INTERVAL 2 HOUR
