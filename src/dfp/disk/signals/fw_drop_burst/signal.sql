WITH w AS (
  SELECT *, count(*) OVER (PARTITION BY remote_ip ORDER BY time RANGE
    INTERVAL 10 MINUTE PRECEDING) c
  FROM fw_event WHERE action = 'DROP' AND direction = 'OUT' AND remote_ip IS NOT NULL
)
SELECT entity_id, 'dropped beacon burst to ' || remote_ip || ' (' || c || ' in 10m)' AS summary,
  json_object('remote_ip', remote_ip, 'remote_port', remote_port, 'count', c,
              'time', time) AS detail
FROM w WHERE c >= 20
