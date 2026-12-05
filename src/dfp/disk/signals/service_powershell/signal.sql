SELECT entity_id,
  'service launches a script interpreter: ' || name AS summary,
  json_object('name', name, 'image_path', image_path) AS detail
FROM service_entry
WHERE snapshot_id IS NULL
  AND image_path IS NOT NULL
  AND regexp_matches(lower(image_path),
      '(powershell|cmd\.exe|wscript|cscript|mshta)(.*(enc|noprofile|hidden|bypass|/c\b))')
