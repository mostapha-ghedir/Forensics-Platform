SELECT entity_id,
  'autorun command launches obfuscated powershell: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND (key_path LIKE '%CurrentVersion\Run%'
       OR key_path LIKE '%Winlogon%'
       OR key_path LIKE '%Policies\Explorer\Run%')
  AND (regexp_matches(lower(value_data), 'encodedcommand|-enc|-e\b|noprofile|nop\b|-w +hidden|windowstyle +hidden')
       OR regexp_matches(lower(value_data), '(iex|invoke-expression)\s*\(')
       OR regexp_matches(lower(value_data), 'frombase64string'))
