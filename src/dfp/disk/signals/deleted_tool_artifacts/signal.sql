-- Deleted offensive-tool entries in the file listing. FAT deletion wipes the
-- FIRST character of the name (rclone.exe -> ?clone.exe), so every pattern is
-- matched from the second character on - substring(lower(name), 2) - which
-- also matches intact NTFS names.
SELECT entity_id,
       'deleted attack tool: ' || name AS summary,
       json_object('path', path, 'size', size, 'is_deleted', is_deleted,
                   'mtime', mtime, 'meta_addr', meta_addr) AS detail
FROM file_record
WHERE is_deleted
  AND (substring(lower(name), 2) LIKE '%clone.exe%'
    OR substring(lower(name), 2) LIKE '%imikatz%'
    OR substring(lower(name), 2) LIKE '%sexec%'
    OR substring(lower(name), 2) LIKE '%harphound%'
    OR substring(lower(name), 2) LIKE '%rocdump%'
    OR substring(lower(name), 2) LIKE '%dfind%'
    OR substring(lower(name), 2) LIKE '%eatbelt%'
    OR substring(lower(name), 2) LIKE '%ubeus%'
    OR substring(lower(name), 2) LIKE '%miexec%'
    OR substring(lower(name), 2) LIKE '%tdsutil%')
