WITH created AS (
  SELECT entity_id,
         coalesce(json_extract_string(detail, '$.event.TargetUserName'),
                  json_extract_string(detail, '$.TargetUserName')) AS acct,
         time
  FROM event_record
  WHERE event_id = 4720
    AND coalesce(json_extract_string(detail, '$.event.TargetUserName'),
                 json_extract_string(detail, '$.TargetUserName')) IS NOT NULL
),
logons AS (
  SELECT coalesce(json_extract_string(detail, '$.event.TargetUserName'),
                  json_extract_string(detail, '$.TargetUserName')) AS acct,
         time
  FROM event_record
  WHERE event_id = 4624
)
SELECT c.entity_id,
  'account created then used: ' || l.acct AS summary,
  json_object('account', l.acct, 'created', c.time, 'logon', l.time) AS detail
FROM created c JOIN logons l ON l.acct = c.acct AND l.time >= c.time
