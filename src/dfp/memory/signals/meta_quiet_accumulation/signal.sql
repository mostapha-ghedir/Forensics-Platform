WITH g AS (
  SELECT entity_id, grp, max(weight) AS w
  FROM signal_hits WHERE level = 1 AND benign = 0 GROUP BY entity_id, grp
),
e AS (
  SELECT entity_id, count(*) AS kinds, sum(w) AS total, max(w) AS strongest FROM g GROUP BY entity_id
)
SELECT entity_id,
       'Many weak clues add up: ' || CAST(kinds AS VARCHAR) || ' independent kinds of evidence, none strong alone' AS summary,
       json_object('kinds', kinds, 'total_weight', round(total, 2), 'strongest', strongest) AS detail
FROM e
WHERE kinds >= 3 AND strongest < 2.6 AND total >= 4.5
