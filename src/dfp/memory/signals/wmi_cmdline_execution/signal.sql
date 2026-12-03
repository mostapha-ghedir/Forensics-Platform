-- wmic.exe or PowerShell WMI cmdlets used for remote execution or process creation.
-- "process call create" = spawn a process via WMI (classic lateral movement).
-- "/node:" = remote target specified.
-- "shadowcopy" = ransomware inhibit-recovery via WMI (complements ransomware_inhibit_recovery).
SELECT p.entity_id AS entity_id,
       'WMI execution via cmdline: ' || coalesce(p.cmdline, p.name) AS summary,
       json_object(
           'name',    p.name,
           'pid',     p.pid,
           'cmdline', p.cmdline
       ) AS detail
FROM process p
WHERE p.entity_id IS NOT NULL
  AND p.cmdline IS NOT NULL
  AND (
      (lower(p.name) = 'wmic.exe' AND (
           lower(p.cmdline) LIKE '%process call create%'
        OR lower(p.cmdline) LIKE '%/node:%'
        OR lower(p.cmdline) LIKE '%shadowcopy%delete%'
      ))
   OR (lower(p.name) IN ('powershell.exe', 'pwsh.exe') AND (
           lower(p.cmdline) LIKE '%invoke-wmimethod%'
        OR lower(p.cmdline) LIKE '%get-wmiobject%process%'
        OR lower(p.cmdline) LIKE '%[wmiclass]%'
      ))
  )
GROUP BY p.entity_id, p.name, p.pid, p.cmdline
