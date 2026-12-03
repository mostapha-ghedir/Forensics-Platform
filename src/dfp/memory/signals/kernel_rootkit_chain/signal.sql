WITH triad AS (
  SELECT kd.owner_entity_id AS entity_id
  FROM kernel_driver kd
  JOIN ssdt_hook sh ON sh.owner_entity_id = kd.owner_entity_id
  JOIN system_callback sc ON sc.owner_entity_id = kd.owner_entity_id
  WHERE kd.owner_entity_id IS NOT NULL
    AND kd.service_name IS NOT NULL
    AND sh.is_hooked = true
    AND sc.callback_type IS NOT NULL
    AND (
      kd.service_type = 'KERNEL_DRIVER'
      OR lower(kd.driver_path) NOT LIKE '%\windows\system32\drivers\%'
    )
)
SELECT t.entity_id,
       'kernel rootkit chain: driver + ssdt hook + callback' AS summary,
       json_object(
         'driver_count', COUNT(DISTINCT kd.driver_name),
         'ssdt_hook_count', COUNT(DISTINCT sh.function_name),
         'callback_count', COUNT(DISTINCT sc.callback_type)
       ) AS detail
FROM triad t
JOIN kernel_driver kd ON kd.owner_entity_id = t.entity_id
JOIN ssdt_hook sh ON sh.owner_entity_id = t.entity_id
JOIN system_callback sc ON sc.owner_entity_id = t.entity_id
GROUP BY t.entity_id