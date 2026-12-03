SELECT p.entity_id AS entity_id,
       'phishing: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%attach%exe%'
    OR lower(p.cmdline) LIKE '%attach%'
    OR lower(p.cmdline) LIKE '%thunderbird%attach%'
    OR lower(p.cmdline) LIKE '%mailto:%'
    OR lower(p.cmdline) LIKE '%mime%'
    OR lower(p.cmdline) LIKE '%base64%attachment%'
    OR lower(p.cmdline) LIKE '%phish%'
  )
  AND trim(p.cmdline) <> 'outlook.exe'
