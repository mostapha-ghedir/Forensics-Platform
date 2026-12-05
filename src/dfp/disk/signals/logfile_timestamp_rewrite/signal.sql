SELECT entity_id, 'journal shows metadata rewrite cluster: ' ||
  coalesce(name, CAST(mft_ref AS VARCHAR)) AS
  summary,
  json_object('redo_op', redo_op, 'mft_ref', mft_ref, 'timestamp', timestamp) AS detail
FROM ntfs_log_record
WHERE redo_op IN ('UpdateFileName', 'UpdateFileNameDuplicate', 'WriteEndOfFileRecordSegment')
  AND name IS NOT NULL
