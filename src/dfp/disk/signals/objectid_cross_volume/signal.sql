SELECT entity_id, 'file moved from another volume: ' || coalesce(birth_file_id,
  object_id) AS summary,
  json_object('object_id', object_id, 'birth_volume_id', birth_volume_id,
              'birth_file_id', birth_file_id, 'mft_ref', mft_ref) AS detail
FROM ntfs_object_id
WHERE birth_volume_id IS NOT NULL AND birth_file_id IS NOT NULL
