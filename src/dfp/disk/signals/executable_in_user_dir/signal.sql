-- Executable in a user-writable directory (staging location).
SELECT entity_id,
       'executable staged in user-writable path: ' || path AS summary,
       json_object('path', path, 'size', size, 'deleted', is_deleted,
                   'mtime', mtime) AS detail
FROM file_record
WHERE extension IN ('exe','scr','bat','cmd','com','pif','vbs','js','jar','hta','ps1')
  AND (
       lower(path) LIKE '%\temp\%'
    OR lower(path) LIKE '%\tmp\%'
    OR lower(path) LIKE '%\appdata\%'
    OR lower(path) LIKE '%\users\public\%'
    OR lower(path) LIKE '%\programdata\%'
  )
  AND lower(path) NOT LIKE '%\windows\%'
