SELECT entity_id, 'executable recycled: ' || original_path AS summary,
  json_object('original_path', original_path, 'deleted_time', deleted_time,
              'file_size', file_size) AS detail
FROM recycle_item
WHERE regexp_matches(lower(coalesce(original_path, '')),
  '\.(exe|dll|scr|ps1|bat|cmd|vbs|js|hta|jar|msi)(\.|$)')
