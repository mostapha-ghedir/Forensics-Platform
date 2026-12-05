WITH f AS (
  SELECT entity_id, time,
    coalesce(json_extract_string(detail, '$.event.TargetUserName'),
             json_extract_string(detail, '$.TargetUserName')) AS acct
  FROM event_record WHERE event_id = 4625
    AND coalesce(json_extract_string(detail, '$.event.LogonType'),
                 json_extract_string(detail, '$.LogonType')) = '3'
),
w AS (
  SELECT min(time) t, count(DISTINCT acct) c, min(entity_id) eid
  FROM f GROUP BY date_trunc('minute', time) HAVING count(DISTINCT acct) >= 5
)
SELECT eid AS entity_id, 'password spray: ' || c || ' accounts failed in 10m' AS summary,
  json_object('distinct_accounts', c) AS detail
FROM w
