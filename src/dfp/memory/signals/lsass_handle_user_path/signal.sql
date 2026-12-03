SELECT p.entity_id,
       p.name || ' (' || coalesce(p.image_path, '?') || ') holds a handle to lsass.exe' AS summary,
       json_object('pid', p.pid, 'granted_access', h.granted_access) AS detail
FROM handle h
JOIN process p ON p.entity_id = h.owner_entity_id
WHERE h.handle_type = 'Process' AND lower(h.target_name) LIKE '%lsass.exe%'
  AND (lower(p.image_path) LIKE '%\temp\%' OR lower(p.image_path) LIKE '%\appdata\%'
       OR lower(p.image_path) LIKE '%\users\public\%')
GROUP BY p.entity_id, p.name, p.image_path, p.pid, h.granted_access
