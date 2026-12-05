SELECT entity_id,
  'WMI script consumer (fileless persistence): ' || consumer_name AS summary,
  json_object('script', script, 'filter_query', filter_query) AS detail
FROM wmi_subscription
WHERE consumer_kind = 'activescript' AND script IS NOT NULL
