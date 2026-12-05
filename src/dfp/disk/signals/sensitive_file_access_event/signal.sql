WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn FROM event_record WHERE event_id IN (4659, 4660, 4663)
)
SELECT entity_id, 'credential store accessed: ' || detail AS summary, detail AS detail
FROM live
WHERE rn = 1 AND regexp_matches(lower(coalesce(detail, '')),
  'ntds|lsass|lsass\.dmp|config.{0,3}sam|config.{0,3}security')
