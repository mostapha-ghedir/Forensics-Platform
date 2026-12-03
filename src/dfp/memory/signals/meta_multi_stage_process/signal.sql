WITH t AS (
  SELECT h.entity_id, s.tactic, h.signal_id
  FROM signal_hits h JOIN signal_tactics s ON s.signal_id = h.signal_id
  WHERE h.level = 1 AND h.benign = 0
)
SELECT entity_id,
       'One process shows ' || CAST(count(DISTINCT tactic) AS VARCHAR) || ' different attack stages: '
         || string_agg(DISTINCT tactic, ', ') AS summary,
       json_object('stages', count(DISTINCT tactic), 'signals', count(DISTINCT signal_id)) AS detail
FROM t
GROUP BY entity_id
HAVING count(DISTINCT tactic) >= 3 AND count(DISTINCT signal_id) >= 4
