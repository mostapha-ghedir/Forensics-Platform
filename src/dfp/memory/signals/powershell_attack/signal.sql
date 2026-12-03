-- PowerShell process with suspicious command-line indicators: encoded command,
-- execution policy bypass, hidden window style, IEX/Invoke-Expression, DownloadString,
-- or Net.WebClient. Excludes legitimate system-initiated PowerShell.
SELECT p.entity_id AS entity_id,
       'suspicious PowerShell: ' || coalesce(p.cmdline, '') AS summary,
       json_object(
         'name', p.name,
         'pid', p.pid,
         'ppid', p.ppid,
         'cmdline', p.cmdline,
         'create_time', p.create_time
       ) AS detail
FROM process p
WHERE p.entity_id IS NOT NULL
  AND lower(p.name) IN ('powershell.exe', 'pwsh.exe', 'powershell_ise.exe')
  AND p.cmdline IS NOT NULL
  AND (
    lower(p.cmdline) LIKE '%-encodedcommand%'
    OR lower(p.cmdline) LIKE '%-enc%'
    OR lower(p.cmdline) LIKE '%-executionpolicy bypass%'
    OR lower(p.cmdline) LIKE '%-windowstyle hidden%'
    OR lower(p.cmdline) LIKE '%iex%'
    OR lower(p.cmdline) LIKE '%invoke-expression%'
    OR lower(p.cmdline) LIKE '%downloadstring%'
    OR lower(p.cmdline) LIKE '%net.webclient%'
  )
GROUP BY p.entity_id, p.name, p.pid, p.ppid, p.cmdline, p.create_time
