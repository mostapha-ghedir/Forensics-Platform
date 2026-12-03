WITH member AS (
  SELECT ancestor AS root, descendant AS entity_id FROM lineage
  UNION ALL
  SELECT DISTINCT entity_id AS root, entity_id FROM signal_hits WHERE level = 1 AND benign = 0
),
agg AS (
  SELECT m.root,
         count(DISTINCT h.entity_id) AS members,
         count(DISTINCT s.tactic) AS stages,
         string_agg(DISTINCT s.tactic, ', ') AS stage_list
  FROM member m
  JOIN signal_hits h ON h.entity_id = m.entity_id AND h.level = 1 AND h.benign = 0
  JOIN signal_tactics s ON s.signal_id = h.signal_id
  GROUP BY m.root
  HAVING count(DISTINCT h.entity_id) >= 2 AND count(DISTINCT s.tactic) >= 4
)
SELECT a.root AS entity_id,
       'Process tree: ' || CAST(a.members AS VARCHAR) || ' flagged processes cover '
         || CAST(a.stages AS VARCHAR) || ' attack stages (' || a.stage_list || ')' AS summary,
       json_object('members', a.members, 'stages', a.stages) AS detail
FROM agg a
WHERE NOT EXISTS (
  SELECT 1 FROM agg b JOIN lineage l ON l.ancestor = a.root AND l.descendant = b.root
  WHERE b.stages >= a.stages
)
