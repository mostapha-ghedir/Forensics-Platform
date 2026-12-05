-- Large private RW region: potential heap spray or ransomware buffer
-- Threshold: 16MB (16777216 bytes). Tunable based on environment.
SELECT mr.owner_entity_id AS entity_id,
       'Large private RW region: ' ||
       printf('%.2f', (mr.end_addr - mr.start_addr) / 1048576.0) || ' MB at 0x' ||
       printf('%x', mr.start_addr) AS summary,
       json_object(
         'owner_pid', mr.owner_pid,
         'start_addr', mr.start_addr,
         'end_addr', mr.end_addr,
         'protection', mr.protection,
         'size_bytes', mr.end_addr - mr.start_addr,
         'size_mb', printf('%.2f', (mr.end_addr - mr.start_addr) / 1048576.0),
         'is_private', mr.is_private,
         'mapped_file', COALESCE(mr.mapped_file, '')
       ) AS detail
FROM memory_region mr
JOIN process p ON p.entity_id = mr.owner_entity_id
WHERE mr.is_private = 1
  AND (mr.mapped_file IS NULL OR mr.mapped_file = '')
  AND mr.protection IN ('PAGE_READWRITE', 'PAGE_WRITECOPY')
  AND (mr.end_addr - mr.start_addr) >= 16777216
  AND lower(p.name) NOT IN ('system', 'smss.exe', 'csrss.exe', 'wininit.exe',
                            'winlogon.exe', 'services.exe', 'lsass.exe',
                            'fontdrvhost.exe', 'dwm.exe')
