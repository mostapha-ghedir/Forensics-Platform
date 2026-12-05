-- An encrypted volume was unlocked via the memory-extracted FVEK.
SELECT entity_id,
       'encrypted volume unlocked with memory-extracted FVEK' AS summary,
       json_object('partition_slot', partition_slot, 'protector', protector,
                   'note', note) AS detail
FROM bitlocker_state
WHERE encrypted = false
  AND protector = 'supplied_fvek'
