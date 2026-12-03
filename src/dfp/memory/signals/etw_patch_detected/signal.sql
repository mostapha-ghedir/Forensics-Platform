-- ETW patch: malfind hit whose note mentions ntdll or EtwEventWrite,
-- or a RET-patch pattern in a non-system process.
-- Vol3 malfind notes often contain disassembly; a RET at offset 0 in ntdll region
-- is the classic ETW patch signature.
SELECT m.owner_entity_id AS entity_id,
       'ETW patch detected in process memory' AS summary,
       json_object('start_vpn', m.start_vpn, 'protection', m.protection,
                   'note', m.note, 'owner_pid', m.owner_pid) AS detail
FROM malfind_hit m
JOIN process p ON p.entity_id = m.owner_entity_id
WHERE m.owner_entity_id IS NOT NULL
  AND m.note IS NOT NULL
  AND (
       lower(m.note) LIKE '%ntdll%'
    OR lower(m.note) LIKE '%etwev%'
    OR lower(m.note) LIKE '%ret%0x%'
    OR lower(m.note) LIKE '%c3%'        -- RET opcode hex
  )
  AND lower(p.name) NOT IN ('system', 'smss.exe', 'csrss.exe', 'wininit.exe',
                            'winlogon.exe', 'services.exe', 'lsass.exe')
GROUP BY m.owner_entity_id, m.start_vpn, m.protection, m.note, m.owner_pid
