SELECT entity_id, 'snapshot shows ' || missing_from_live || ' files now gone' AS summary,
  json_object('shadow_copy_id', shadow_copy_id, 'missing_from_live', missing_from_live,
              'creation_time', creation_time) AS detail
FROM vss_snapshot
WHERE missing_from_live >= 100
