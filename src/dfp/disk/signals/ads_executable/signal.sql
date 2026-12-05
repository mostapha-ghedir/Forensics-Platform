-- Executable NTFS alternate data stream behind a carrier file.
SELECT entity_id,
       'executable ADS: ' || path || ':' || ads_name AS summary,
       json_object('path', path, 'ads_name', ads_name, 'size', size,
                   'is_deleted', is_deleted, 'meta_addr', meta_addr) AS detail
FROM file_record
WHERE ads_name IS NOT NULL
  AND extension IN ('exe','dll','sys','scr','bat','cmd','com','ps1','vbs','js',
                    'hta','msi','pif','cpl','jar')
