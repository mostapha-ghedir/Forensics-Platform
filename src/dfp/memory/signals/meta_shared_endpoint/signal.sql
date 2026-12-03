WITH c AS (
  SELECT DISTINCT src AS proc, dst AS ep FROM edges WHERE kind = 'connected_to'
),
public_ep AS (
  SELECT entity_id AS ep, label FROM nodes
  WHERE kind = 'endpoint'
    AND NOT regexp_matches(label, '^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|::1|fe80|f[cd][0-9a-f][0-9a-f]:)')
),
flagged AS (SELECT DISTINCT entity_id FROM signal_hits WHERE level = 1 AND benign = 0),
shared AS (
  SELECT c.ep, p.label, count(DISTINCT c.proc) AS procs, count(DISTINCT f.entity_id) AS flagged_procs
  FROM c JOIN public_ep p ON p.ep = c.ep LEFT JOIN flagged f ON f.entity_id = c.proc
  GROUP BY c.ep, p.label
  HAVING count(DISTINCT f.entity_id) >= 2
)
SELECT DISTINCT c.proc AS entity_id,
       'Talks to ' || s.label || ', also contacted by ' || CAST(s.flagged_procs - 1 AS VARCHAR) || ' other flagged process(es)' AS summary,
       json_object('endpoint', s.label, 'flagged_processes', s.flagged_procs) AS detail
FROM c JOIN shared s ON s.ep = c.ep JOIN flagged f ON f.entity_id = c.proc
