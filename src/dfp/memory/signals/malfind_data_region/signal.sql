WITH h AS (
  SELECT m.owner_entity_id,
         m.protection,
         lower(regexp_extract(coalesce(m.note, ''), '^"?([0-9a-fA-F ]+)', 1)) AS head
  FROM malfind_hit m
  WHERE m.owner_entity_id IS NOT NULL
),
c AS (
  SELECT owner_entity_id, protection, head,
         len(regexp_extract_all(head, '[0-9a-f][0-9a-f]')) AS n_bytes,
         len(regexp_extract_all(head, '[0-9a-f][0-9a-f]')) - len(regexp_extract_all(head, '[1-9a-f][0-9a-f]|0[1-9a-f]')) AS n_zero,
         head LIKE '4d 5a%' AS is_pe,
         regexp_matches(head, '^(?:[0-9a-f][0-9a-f] ){16}ee ff ee ff') AS is_heap_header
  FROM h
),
k AS (
  SELECT *,
         (NOT is_pe) AND (is_heap_header OR (n_bytes >= 32 AND n_zero * 10 >= n_bytes * 9))
           AS is_data_region
  FROM c
)
SELECT owner_entity_id AS entity_id,
       count(*) || ' RWX region(s) holding data only (heap header / near-empty page)' AS summary,
       json_object('regions', count(*), 'heap_headers', sum(CASE WHEN is_heap_header THEN 1 ELSE 0 END)) AS detail
FROM k
WHERE is_data_region
GROUP BY owner_entity_id
