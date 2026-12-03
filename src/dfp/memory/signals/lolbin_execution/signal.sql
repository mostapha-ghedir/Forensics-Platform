-- LOLBin execution with malicious argument patterns.
-- Each pattern is a documented malicious usage from the LOLBAS project.
SELECT p.entity_id AS entity_id,
       'LOLBin abuse: ' || p.name || ' with suspicious args' AS summary,
       json_object('name', p.name, 'pid', p.pid, 'cmdline', p.cmdline) AS detail
FROM process p
WHERE p.entity_id IS NOT NULL
  AND p.cmdline IS NOT NULL
  AND (
    -- certutil: download or decode
    (lower(p.name) = 'certutil.exe' AND (
         lower(p.cmdline) LIKE '%-urlcache%'
      OR lower(p.cmdline) LIKE '%-verifyctl%http%'
      OR lower(p.cmdline) LIKE '%-decode%'
      OR lower(p.cmdline) LIKE '%-encode%'
    ))
    -- regsvr32: scriptlet/COM execution
    OR (lower(p.name) = 'regsvr32.exe' AND (
         lower(p.cmdline) LIKE '%/i:http%'
      OR lower(p.cmdline) LIKE '%scrobj%'
      OR lower(p.cmdline) LIKE '%/s /u /i:%'
    ))
    -- mshta: remote script
    OR (lower(p.name) = 'mshta.exe' AND (
         lower(p.cmdline) LIKE '%http%'
      OR lower(p.cmdline) LIKE '%vbscript%'
      OR lower(p.cmdline) LIKE '%javascript%'
    ))
    -- installutil: code execution
    OR (lower(p.name) = 'installutil.exe' AND (
         lower(p.cmdline) LIKE '%/logfile=%'
      OR lower(p.cmdline) LIKE '%/logtoconsole%'
    ))
    -- msbuild: inline task execution
    OR (lower(p.name) = 'msbuild.exe' AND (
         lower(p.cmdline) LIKE '%\temp\%'
      OR lower(p.cmdline) LIKE '%\appdata\%'
    ))
    -- odbcconf: DLL loading
    OR (lower(p.name) = 'odbcconf.exe' AND lower(p.cmdline) LIKE '%regsvr%')
    -- xwizard: arbitrary execution
    OR (lower(p.name) = 'xwizard.exe' AND lower(p.cmdline) LIKE '%runwizard%')
  )
GROUP BY p.entity_id, p.name, p.pid, p.cmdline
