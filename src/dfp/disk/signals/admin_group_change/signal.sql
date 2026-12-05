WITH live AS (
  SELECT *, row_number() OVER (PARTITION BY channel, record_id ORDER BY snapshot_id
    NULLS FIRST) rn
  FROM event_record WHERE event_id IN (4728, 4732)
)
SELECT entity_id,
  'member added to a privileged group (event ' || event_id || ')' AS summary,
  detail AS detail
FROM live WHERE rn = 1
