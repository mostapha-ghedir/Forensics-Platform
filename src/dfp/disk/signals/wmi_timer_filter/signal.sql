SELECT entity_id, 'WMI timer-driven subscription: ' || coalesce(consumer_name,
  filter_name) AS summary,
  json_object('filter_query', filter_query, 'command', command) AS detail
FROM wmi_subscription
WHERE filter_query IS NOT NULL
  AND (regexp_matches(filter_query, '(?i)\bWITHIN\b')
       OR regexp_matches(filter_query, '(?i)__Timer'))
