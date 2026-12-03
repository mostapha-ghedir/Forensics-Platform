-- Outbound connection to remote ports used for lateral movement (SMB 445, RDP 3389,
-- WinRM 5985/5986, SSH 22, WMI 135). Exclude known legitimate system processes
-- and browsers (which may legitimately reach out on these ports for proxy/WPAD).
SELECT c.owner_entity_id AS entity_id,
       'lateral movement connection: ' || c.remote_addr || ':' || c.remote_port || ' (' || c.protocol || ')' AS summary,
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
  AND c.remote_port IN (445, 3389, 5985, 5986, 22, 135)
  AND lower(c.protocol) IN ('tcp', 'tcp4', 'tcp6')
  -- Exclude system services and browsers that legitimately use these ports
  AND lower(p.name) NOT IN ('system', 'svchost.exe', 'lsass.exe', 'services.exe',
                            'winlogon.exe', 'csrss.exe', 'smss.exe', 'wininit.exe',
                            'chrome.exe', 'firefox.exe', 'msedge.exe', 'iexplore.exe')
  -- Exclude local/loopback destinations
  AND c.remote_addr NOT IN ('127.0.0.1', '::1')
  AND lower(c.remote_addr) NOT LIKE 'fe80:%'
GROUP BY c.owner_entity_id, c.protocol, c.local_addr, c.local_port, c.remote_addr, c.remote_port, c.state
