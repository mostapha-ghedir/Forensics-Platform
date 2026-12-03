SELECT COALESCE(rk.owner_entity_id, rk.entity_id) AS entity_id,
       'registry persistence: ' || rk.key_path || '\\' || rk.value_name AS summary,
       json_object(
         'owner_pid', rk.owner_pid,
         'key_path', rk.key_path,
         'value_name', rk.value_name,
         'value_data', rk.value_data,
         'key_type', rk.key_type
       ) AS detail
FROM registry_key rk
WHERE rk.key_type IN ('Run', 'RunOnce', 'Winlogon', 'Services')
  AND rk.value_data IS NOT NULL
  AND rk.value_data != ''
  AND (
    lower(rk.value_data) LIKE '%temp%'
    OR lower(rk.value_data) LIKE '%appdata%'
    OR lower(rk.value_data) LIKE '%users%'
    OR (
      lower(rk.value_data) NOT LIKE '%windows%system32%'
      AND lower(rk.value_data) NOT LIKE '%program files%'
    )
  )
  AND lower(rk.value_data) NOT LIKE '%realtek%'
  AND lower(rk.value_data) NOT LIKE '%nvidia%'
  AND lower(rk.value_data) NOT LIKE '%intel%'
  AND lower(rk.value_data) NOT LIKE '%adobe%'
