SELECT owner_entity_id AS entity_id,
       'YARA VM evasion: ' || rule AS summary,
       json_object('rule', rule, 'owner_pid', owner_pid, 'hit_offset', "offset") AS detail
FROM scan_hit
WHERE (
    lower(rule) LIKE '%vmware%'
    OR lower(rule) LIKE '%vbox%'
    OR lower(rule) LIKE '%virtualbox%'
    OR lower(rule) LIKE '%qemu%'
    OR lower(rule) LIKE '%sandbox%'
    OR lower(rule) LIKE '%anti-vm%'
    OR lower(rule) LIKE '%anti_sandbox%'
  )
  AND owner_entity_id IS NOT NULL
