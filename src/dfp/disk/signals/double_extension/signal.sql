-- Double extension: document extension followed by an executable one.
SELECT entity_id,
       'double extension executable: ' || name AS summary,
       json_object('path', path, 'size', size, 'deleted', is_deleted) AS detail
FROM file_record
WHERE regexp_matches(lower(name), '\.(pdf|docx?|xlsx?|pptx?|txt|jpg|jpeg|png|zip)\.(exe|scr|bat|cmd|com|pif|vbs|js|jar|hta|ps1)$')
