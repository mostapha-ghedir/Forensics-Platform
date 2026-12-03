-- Suspicious process spawned by WmiPrvSE.exe or wmic.exe.
-- WMI spawning cmd/powershell/scripting engines is a strong lateral movement indicator.
-- We join child to parent by PPID to find the parent name.
SELECT child.entity_id AS entity_id,
       'WMI spawned suspicious child: ' || child.name AS summary,
       json_object(
           'child_name', child.name,
           'child_pid', child.pid,
           'child_cmdline', child.cmdline,
           'parent_name', parent.name,
           'parent_pid', parent.pid
       ) AS detail
FROM process child
JOIN process parent ON parent.pid = child.ppid
WHERE lower(parent.name) IN ('wmiprvse.exe', 'wmic.exe')
  AND lower(child.name) IN (
      'cmd.exe', 'powershell.exe', 'pwsh.exe',
      'cscript.exe', 'wscript.exe', 'mshta.exe',
      'certutil.exe', 'regsvr32.exe', 'rundll32.exe',
      'msiexec.exe', 'bitsadmin.exe'
  )
