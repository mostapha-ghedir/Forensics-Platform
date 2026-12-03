-- Process doppelgänging: hollow_process artifact for a process that is NOT a known
-- legitimate hollow candidate (sppsvc, werfault, etc.).
-- hollow_process = memory/disk image mismatch detected by Vol3 hollowprocesses.
SELECT h.owner_entity_id AS entity_id,
       'process doppelgänging / hollowing: ' || h.process_name AS summary,
       json_object('process_name', h.process_name, 'owner_pid', h.owner_pid,
                   'note', h.note) AS detail
FROM hollow_process h
WHERE h.owner_entity_id IS NOT NULL
  AND lower(h.process_name) NOT IN (
      'sppsvc.exe', 'werfault.exe', 'werfaultsecure.exe',
      'searchindexer.exe', 'searchprotocolhost.exe', 'searchfilterhost.exe'
  )
