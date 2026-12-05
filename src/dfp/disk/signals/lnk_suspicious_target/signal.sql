-- Shortcuts / jump-list destinations pointing at attack tooling or staged
-- payloads in user-writable paths. User-activity evidence that survives the
-- deletion of the target (Recent items, Desktop, jumplists).
SELECT entity_id,
  'suspicious shortcut/jumplist target: ' || target_path AS summary,
  json_object('source_path', source_path, 'target_path', target_path,
              'entry_kind', entry_kind) AS detail
FROM (
  SELECT entity_id, source_path, target_path, 'lnk' AS entry_kind FROM lnk_entry
  UNION ALL
  SELECT entity_id, source_path, target_path, entry_kind FROM jumplist_entry
)
WHERE target_path IS NOT NULL AND (
  lower(target_path) LIKE '%\users\public\%'
  OR lower(target_path) LIKE '%\appdata\local\temp\%'
  OR lower(target_path) LIKE '%\programdata\%'
  OR lower(target_path) LIKE '%vssadmin%'
  OR lower(target_path) LIKE '%mimikatz%'
  OR lower(target_path) LIKE '%psexec%'
  OR lower(target_path) LIKE '%procdump%'
  OR lower(target_path) LIKE '%rclone%'
  OR lower(target_path) LIKE '%sharphound%'
  OR lower(target_path) LIKE '%rubeus%'
  OR lower(target_path) LIKE '%lsass%dmp%'
)
