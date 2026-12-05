SELECT entity_id, 'crashed binary ran from a user path: ' || app_path AS summary,
  json_object('app_path', app_path, 'event_time', event_time, 'event_type',
              event_type) AS detail
FROM wer_report
WHERE kind = 'wer_file' AND lower(coalesce(app_path, '')) LIKE '%\users\%'
