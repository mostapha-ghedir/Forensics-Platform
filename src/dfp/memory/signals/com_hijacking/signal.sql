-- COM hijacking: HKCU\Software\Classes\CLSID entry pointing to a user-writable path.
-- Per-user COM registration overrides system-wide HKLM registration.
-- A value_data pointing to Temp/AppData is the malicious payload path.
SELECT r.entity_id AS entity_id,
       'COM hijacking: HKCU CLSID override pointing to ' || r.value_data AS summary,
       json_object('key_path', r.key_path, 'value_name', r.value_name,
                   'value_data', r.value_data, 'key_type', r.key_type) AS detail
FROM registry_key r
WHERE r.entity_id IS NOT NULL
  AND lower(r.key_path) LIKE '%hkcu%software%classes%clsid%'
  AND r.value_data IS NOT NULL
  AND (
       lower(r.value_data) LIKE '%\temp\%'
    OR lower(r.value_data) LIKE '%\appdata\%'
    OR lower(r.value_data) LIKE '%\users\public\%'
    OR lower(r.value_data) LIKE '%\programdata\%'
    OR lower(r.value_data) LIKE '%.dll'
  )
