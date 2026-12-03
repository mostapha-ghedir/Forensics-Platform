-- Direct syscall / unbacked thread: suspicious_thread with start_path NULL or empty
-- (thread starts in memory not backed by any loaded module).
-- Excludes known legitimate unbacked starters (thread pool, .NET JIT).
SELECT t.owner_entity_id AS entity_id,
       'direct syscall / unbacked thread start at 0x' || printf('%X', t.start_address) AS summary,
       json_object('tid', t.tid, 'start_address', t.start_address,
                   'start_path', t.start_path, 'protection', t.protection,
                   'note', t.note) AS detail
FROM suspicious_thread t
JOIN process p ON p.entity_id = t.owner_entity_id
WHERE t.owner_entity_id IS NOT NULL
  AND (t.start_path IS NULL OR t.start_path = '' OR t.start_path = 'N/A')
  AND lower(p.name) NOT IN ('system', 'smss.exe', 'csrss.exe', 'wininit.exe',
                            'winlogon.exe', 'services.exe', 'svchost.exe')
