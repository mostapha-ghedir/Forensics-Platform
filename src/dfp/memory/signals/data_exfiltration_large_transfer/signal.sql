-- Outbound connection from a non-browser, non-system process to an external IP on a
-- non-standard port (not 80/443/53). Indicates potential data exfiltration.
-- Excludes localhost/link-local and known browser/system processes.
SELECT c.owner_entity_id AS entity_id,
       'external connection: ' || c.remote_addr || ':' || c.remote_port || ' (' || c.protocol || ')' AS summary,
       json_object(
         'protocol', c.protocol,
         'local_addr', c.local_addr,
         'local_port', c.local_port,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port,
         'state', c.state
       ) AS detail
FROM connection c
JOIN process p ON p.entity_id = c.owner_entity_id
WHERE c.owner_entity_id IS NOT NULL
  AND lower(c.protocol) IN ('tcp', 'tcp4', 'tcp6')
  -- Non-standard ports (exclude HTTP/HTTPS/DNS)
  AND c.remote_port NOT IN (80, 443, 53)
  -- Exclude localhost and link-local
  AND c.remote_addr NOT IN ('127.0.0.1', '::1')
  AND lower(c.remote_addr) NOT LIKE 'fe80:%'
  -- Exclude system services and browsers
  AND lower(p.name) NOT IN ('system', 'svchost.exe', 'lsass.exe', 'services.exe',
                            'winlogon.exe', 'csrss.exe', 'smss.exe', 'wininit.exe',
                            'chrome.exe', 'firefox.exe', 'msedge.exe', 'iexplore.exe',
                            'dllhost.exe', 'rundll32.exe')
GROUP BY c.owner_entity_id, c.protocol, c.local_addr, c.local_port, c.remote_addr, c.remote_port, c.state
