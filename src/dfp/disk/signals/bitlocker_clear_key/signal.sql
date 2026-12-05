-- A BitLocker volume whose VMK carries a clear key protector: unprotected
-- on-disk key material, unlockable without credentials.
SELECT entity_id,
  'BitLocker clear key protector: volume unlockable without credentials' AS summary,
  json_object('partition_slot', partition_slot, 'note', note) AS detail
FROM bitlocker_state
WHERE protector = 'clear_key'
