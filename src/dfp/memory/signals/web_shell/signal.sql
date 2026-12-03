SELECT p.entity_id,
       'web shell: ' || p.name || ' (PID ' || CAST(p.pid AS VARCHAR) || ') -> ' || c.remote_addr || ':' || CAST(c.remote_port AS VARCHAR) AS summary,
       json_object(
         'process_name', p.name,
         'pid', p.pid,
         'image_path', p.image_path,
         'local_port', c.local_port,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port,
         'protocol', c.protocol,
         'state', c.state
       ) AS detail
FROM process p
JOIN connection c ON c.owner_entity_id = p.entity_id
WHERE p.entity_id IS NOT NULL
  AND c.owner_entity_id IS NOT NULL
  AND lower(p.name) IN ('w3wp.exe', 'httpd.exe', 'nginx.exe', 'tomcat.exe', 'tomcat6.exe', 'tomcat7.exe', 'tomcat8.exe', 'tomcat9.exe', 'php-cgi.exe', 'php.exe', 'apache.exe')
  AND c.local_port IN (80, 443, 8080, 8443)
  AND (
    EXISTS (
      SELECT 1 FROM process pc
      WHERE pc.ppid = p.pid
        AND lower(pc.name) IN ('cmd.exe', 'powershell.exe', 'bash.exe', 'sh.exe', 'python.exe', 'perl.exe', 'ruby.exe')
    )
    OR EXISTS (
      SELECT 1 FROM registry_key r
      WHERE r.owner_entity_id = p.entity_id
        AND r.key_path LIKE '%\Inetpub\%'
        AND (r.value_data LIKE '%.asp' OR r.value_data LIKE '%.aspx' OR r.value_data LIKE '%.jsp' OR r.value_data LIKE '%.php')
    )
  )
GROUP BY p.entity_id, p.name, p.pid, p.image_path, c.local_port, c.remote_addr, c.remote_port, c.protocol, c.state