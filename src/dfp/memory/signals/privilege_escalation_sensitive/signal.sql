-- Process holds sensitive Windows privileges that enable elevation or system manipulation.
-- SeDebugPrivilege (debug any process), SeTcbPrivilege (act as OS), SeTakeOwnershipPrivilege,
-- SeLoadDriverPrivilege (load drivers), SeBackupPrivilege/SeRestorePrivilege (bypass ACLs).
-- Normal user processes rarely hold these; SYSTEM, services, and admins do.
SELECT pv.owner_entity_id AS entity_id,
       'sensitive privilege: ' || pv.privilege_name AS summary,
       json_object(
         'privilege_name', pv.privilege_name,
         'is_enabled', pv.is_enabled,
         'attributes', pv.attributes
       ) AS detail
FROM process_privileges pv
JOIN process p ON p.entity_id = pv.owner_entity_id
WHERE pv.owner_entity_id IS NOT NULL
  AND pv.is_enabled = true
  AND lower(pv.privilege_name) IN (
    'sedebugprivilege', 'setcbprivilege', 'setakeownershipprivilege',
    'seloaddriverprivilege', 'sebackupprivilege', 'serestoreprivilege'
  )
  -- Known legitimate holders: exclude to reduce noise
  AND lower(p.name) NOT IN ('system', 'lsass.exe', 'services.exe', 'svchost.exe',
                            'winlogon.exe', 'csrss.exe', 'smss.exe', 'wininit.exe')
GROUP BY pv.owner_entity_id, pv.privilege_name, pv.is_enabled, pv.attributes
