SELECT entity_id, 'mark-of-the-web ADS on: ' || path AS summary,
  json_object('path', path, 'ads_name', ads_name) AS detail
FROM file_record
WHERE snapshot_id IS NULL AND ads_name LIKE '%Zone.Identifier%'
