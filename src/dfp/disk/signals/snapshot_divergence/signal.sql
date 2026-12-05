-- Snapshot divergence: the shadow-copy store kept a pre-change copy of a
-- volume block; the live block differs. Old/new hashes are in the detail.
SELECT entity_id,
  'snapshot divergence: ' || divergent_blocks ||
  ' block(s) changed since the snapshot' AS summary,
  json_object('shadow_copy_id', shadow_copy_id, 'store_id', store_id,
              'creation_time', creation_time, 'block_count', block_count,
              'diverged_detail', diverged_detail) AS detail
FROM vss_snapshot
WHERE divergent_blocks > 0
