WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn
  FROM event_record WHERE event_id = 4104
)
SELECT entity_id,
  'PowerShell script block contains a download cradle' AS summary,
  detail AS detail
FROM live
WHERE rn = 1
  AND (regexp_matches(detail, '(?i)(iex|invoke-expression)\s*\(')
       OR regexp_matches(detail, '(?i)net\.webclient|downloadstring|invoke-webrequest|'
          'invoke-restmethod|start-bitstransfer')
       OR regexp_matches(detail, '(?i)frombase64string'))
