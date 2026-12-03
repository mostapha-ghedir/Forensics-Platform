WITH par AS (
  SELECT p.entity_id, p.pid, p.ppid, lower(p.name) AS lname, lower(pp.name) AS pname,
         p.image_path, p.cmdline
  FROM process p
  JOIN process pp ON pp.pid = p.ppid AND pp.create_time <= p.create_time
  QUALIFY row_number() OVER (PARTITION BY p.entity_id ORDER BY pp.create_time DESC) = 1
)
SELECT entity_id,
       pname || ' started ' || lname AS summary,
       json_object('parent', pname, 'child', lname, 'child_pid', pid, 'cmdline', cmdline) AS detail
FROM par
WHERE pname IN ('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'msaccess.exe',
                'mspub.exe', 'visio.exe', 'onenote.exe', 'acrord32.exe', 'acrobat.exe')
  AND lname IN ('cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe',
                'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'wmic.exe')
