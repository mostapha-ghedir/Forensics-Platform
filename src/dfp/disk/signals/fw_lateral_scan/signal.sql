WITH w AS (
  SELECT entity_id, remote_port, remote_ip, program_path, time,
    date_trunc('minute', time) - INTERVAL (EXTRACT(minute FROM time) % 5) MINUTE AS bucket
  FROM fw_event WHERE direction = 'OUT' AND remote_port IS NOT NULL
),
g AS (
  SELECT bucket, count(DISTINCT remote_port) c, min(entity_id) eid,
    min(remote_ip) rip, min(program_path) pp
  FROM w GROUP BY bucket
)
SELECT eid AS entity_id, 'outbound scan: ' || c || ' distinct ports in 5m' AS summary,
  json_object('count', c, 'remote_ip', rip, 'program_path', pp) AS detail
FROM g WHERE c >= 15
