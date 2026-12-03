SELECT COALESCE(kd.owner_entity_id, kd.entity_id) AS entity_id,
       'suspicious kernel driver: ' || kd.driver_name || ' (' || kd.driver_path || ')' AS summary,
       json_object(
         'owner_pid', kd.owner_pid,
         'driver_name', kd.driver_name,
         'driver_path', kd.driver_path,
         'start_addr', kd.start_addr,
         'service_name', kd.service_name,
         'start_type', kd.start_type
       ) AS detail
FROM kernel_driver kd
WHERE kd.driver_path IS NOT NULL
  AND (
    lower(kd.driver_path) LIKE '%temp%'
    OR lower(kd.driver_path) LIKE '%appdata%'
    OR lower(kd.driver_path) LIKE '%users%'
    OR lower(kd.driver_path) LIKE '%public%'
    OR (
      lower(kd.driver_path) NOT LIKE '%windows%system32%drivers%'
      AND lower(kd.driver_path) NOT LIKE '%program files%'
      AND lower(kd.driver_path) NOT LIKE '%windows%system32%'
    )
  )
