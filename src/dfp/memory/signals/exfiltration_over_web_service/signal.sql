SELECT p.entity_id AS entity_id,
       'exfiltration over web service: ' || p.cmdline || ' -> ' || c.remote_addr AS summary,
       json_object(
         'cmdline', p.cmdline,
         'pid', p.pid,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port
       ) AS detail
FROM process p
JOIN connection c ON c.owner_entity_id = p.entity_id
WHERE c.remote_addr IS NOT NULL
  AND c.remote_addr NOT LIKE '127.%'
  AND c.remote_addr NOT LIKE '10.%'
  AND c.remote_addr NOT LIKE '172.16.%'
  AND c.remote_addr NOT LIKE '192.168.%'
  AND c.remote_port IN (443, 80, 8080, 8443)
  AND (
    lower(p.cmdline) LIKE '%onedrive%'
    OR lower(p.cmdline) LIKE '%dropbox%'
    OR lower(p.cmdline) LIKE '%google drive%'
    OR lower(p.cmdline) LIKE '%mega%'
    OR lower(p.cmdline) LIKE '%mediafire%'
    OR lower(p.cmdline) LIKE '%pastebin%'
    OR lower(p.cmdline) LIKE '%gist.github%'
    OR lower(p.cmdline) LIKE '%webhook%'
    OR lower(p.cmdline) LIKE '%slack%'
    OR lower(p.cmdline) LIKE '%discord%'
    OR lower(p.cmdline) LIKE '%telegram%'
  )
