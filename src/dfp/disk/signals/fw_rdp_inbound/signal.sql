SELECT entity_id, 'inbound RDP traffic from ' || remote_ip AS summary,
  json_object('remote_ip', remote_ip, 'action', action, 'time', time) AS detail
FROM fw_event
WHERE direction = 'IN' AND local_port = 3389
