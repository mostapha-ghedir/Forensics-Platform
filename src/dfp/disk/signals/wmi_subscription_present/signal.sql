SELECT entity_id,
  'WMI event subscription: ' || coalesce(consumer_name, filter_name) AS summary,
  json_object('filter', filter_name, 'query', filter_query, 'consumer_kind',
              consumer_kind, 'command', command, 'script', script) AS detail
FROM wmi_subscription
