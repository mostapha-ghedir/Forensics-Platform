SELECT r.owner_entity_id AS entity_id,
       'password filter dll: ' || r.value_data || ' in Notification Packages' AS summary,
       json_object(
         'key_path', r.key_path,
         'value_name', r.value_name,
         'value_data', r.value_data,
         'dll_loaded_as_driver', CASE WHEN kd.driver_name IS NOT NULL THEN 1 ELSE 0 END,
         'driver_path', kd.driver_path
       ) AS detail
FROM registry_key r
JOIN process p ON p.entity_id = r.owner_entity_id
LEFT JOIN kernel_driver kd
  ON lower(kd.driver_name) = lower(r.value_data)
  OR lower(kd.driver_path) LIKE '%' || lower(r.value_data)
WHERE r.owner_entity_id IS NOT NULL
  AND r.key_path LIKE '%\Control\Lsa'
  AND lower(r.value_name) = 'notification packages'
  AND r.value_data IS NOT NULL
  AND r.value_data != ''
  AND lower(r.value_data) NOT LIKE '%scecli%'
  AND lower(r.value_data) NOT LIKE '%passfilt%'
  AND lower(r.value_data) NOT LIKE '%npthk%'
GROUP BY r.owner_entity_id, r.key_path, r.value_name, r.value_data, kd.driver_name, kd.driver_path