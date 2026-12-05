SELECT entity_id, 'non-system program network activity: ' || program_path AS summary,
  json_object('program_path', program_path, 'remote_ip', remote_ip, 'remote_port',
              remote_port, 'action', action) AS detail
FROM fw_event
WHERE direction = 'OUT' AND program_path IS NOT NULL
  AND lower(program_path) LIKE '%\users\%'
  AND lower(program_path) NOT LIKE '%\program files\%'
