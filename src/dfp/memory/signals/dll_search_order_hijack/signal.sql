SELECT mr.owner_entity_id AS entity_id,
       'dll search order hijack: ' || p.name || ' loaded ' || mr.mapped_file AS summary,
       json_object(
         'process_name', p.name,
         'mapped_file', mr.mapped_file,
         'dll_name', substr(mr.mapped_file, length(mr.mapped_file) - instr(reverse(mr.mapped_file), '\\') + 2),
         'protection', mr.protection,
         'is_private', mr.is_private
       ) AS detail
FROM memory_region mr
JOIN process p ON p.entity_id = mr.owner_entity_id
WHERE mr.owner_entity_id IS NOT NULL
  AND mr.mapped_file IS NOT NULL
  AND mr.mapped_file != ''
  AND lower(mr.mapped_file) LIKE '%.dll'
  AND (
    lower(mr.mapped_file) LIKE '%\temp\%'
    OR lower(mr.mapped_file) LIKE '%\appdata\local\temp\%'
    OR lower(mr.mapped_file) LIKE '%\users\public\%'
    OR lower(mr.mapped_file) LIKE '%\programdata\%'
    OR (
      p.image_path IS NOT NULL
      AND p.image_path != ''
      AND substr(mr.mapped_file, 1, length(mr.mapped_file) - instr(reverse(mr.mapped_file), '\\')) = substr(p.image_path, 1, length(p.image_path) - instr(reverse(p.image_path), '\\'))
      AND lower(p.image_path) NOT LIKE '%\windows\system32\%'
      AND lower(p.image_path) NOT LIKE '%\windows\syswow64\%'
      AND lower(p.image_path) NOT LIKE '%\appdata\local\slack\%'
      AND lower(p.image_path) NOT LIKE '%\appdata\local\google\%'
      AND lower(p.image_path) NOT LIKE '%\appdata\local\microsoft\%'
      AND lower(p.image_path) NOT LIKE '%\appdata\local\packages\%'
    )
  )
  AND lower(mr.mapped_file) NOT LIKE '%\node_modules\%'
  AND lower(mr.mapped_file) NOT LIKE '%\electron\%'
  AND lower(mr.mapped_file) NOT LIKE '%\app-%\%.dll'
  AND lower(mr.mapped_file) NOT LIKE '%\slack\%'
  AND lower(mr.mapped_file) NOT LIKE '%\teams\%'
  AND lower(mr.mapped_file) NOT LIKE '%\chrome\%'
  AND lower(mr.mapped_file) NOT LIKE '%\firefox\%'
  AND lower(mr.mapped_file) NOT LIKE '%\edge\%'
  AND lower(mr.mapped_file) NOT LIKE '%\windows\system32\%'
  AND lower(mr.mapped_file) NOT LIKE '%\windows\syswow64\%'
  AND lower(mr.mapped_file) NOT LIKE '%\windows\winsxs\%'
GROUP BY mr.owner_entity_id, p.name, mr.mapped_file, mr.protection, mr.is_private