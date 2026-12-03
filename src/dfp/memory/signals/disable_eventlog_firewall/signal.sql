SELECT r.owner_entity_id AS entity_id,
       'defense evasion: ' || r.key_path || '\\' || r.value_name || ' = ' || r.value_data AS summary,
       json_object(
         'key_path', r.key_path,
         'value_name', r.value_name,
         'value_data', r.value_data,
         'key_type', r.key_type
       ) AS detail
FROM registry_key r
JOIN process p ON p.entity_id = r.owner_entity_id
WHERE r.owner_entity_id IS NOT NULL
  AND (
    -- Disable Event Logging (T1562.002) - service Start = 4 (disabled)
    (r.key_path LIKE '%\Services\EventLog\%' AND lower(r.value_name) = 'start' AND r.value_data = '4')
    -- Disable Event Logging via retention = 0
    OR (r.key_path LIKE '%\Policies\Microsoft\Windows\EventLog\%' AND lower(r.value_name) = 'retention' AND r.value_data = '0')
    -- Disable Firewall (T1562.004) - EnableFirewall = 0
    OR (r.key_path LIKE '%\SharedAccess\Parameters\FirewallPolicy\%' AND lower(r.value_name) = 'enablefirewall' AND r.value_data = '0')
    OR (r.key_path LIKE '%\Policies\Microsoft\WindowsFirewall\%' AND lower(r.value_name) = 'enablefirewall' AND r.value_data = '0')
  )
  AND (
    -- Exclude Group Policy paths (legitimate admin changes)
    r.key_path NOT LIKE '%\Policies\%'
    -- But still flag direct service/policy modifications outside GPO
  )
GROUP BY r.owner_entity_id, r.key_path, r.value_name, r.value_data, r.key_type