-- PATH, COMSPEC, or PATHEXT pointing to a user-writable location.
-- Attackers place a malicious binary in Temp/AppData and prepend it to PATH so it runs
-- before the legitimate system binary (T1574.007).
-- We match on lower-cased values to avoid case-sensitivity false negatives.
-- Excluded: known installer/setup processes that legitimately modify PATH temporarily.
SELECT e.owner_entity_id AS entity_id,
       'suspicious env var ' || e.var_name || ' points to user-writable path' AS summary,
       json_object('var_name', e.var_name, 'var_value', e.var_value, 'process', p.name) AS detail
FROM envars e
JOIN process p ON p.entity_id = e.owner_entity_id
WHERE e.owner_entity_id IS NOT NULL
  AND upper(e.var_name) IN ('PATH', 'COMSPEC', 'PATHEXT')
  AND (
       lower(e.var_value) LIKE '%\temp\%'
    OR lower(e.var_value) LIKE '%\tmp\%'
    OR lower(e.var_value) LIKE '%\appdata\%'
    OR lower(e.var_value) LIKE '%\public\%'
    OR lower(e.var_value) LIKE '%\programdata\%'
  )
  AND lower(p.name) NOT IN ('msiexec.exe', 'setup.exe', 'install.exe', 'installer.exe')
GROUP BY e.owner_entity_id, e.var_name, e.var_value, p.name
