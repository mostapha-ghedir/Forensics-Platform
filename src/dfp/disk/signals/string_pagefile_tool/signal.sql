SELECT entity_id, 'tool name in swap file: ' || text AS summary,
  json_object('text', text, 'offset', "offset", 'encoding', encoding) AS detail
FROM string_hit
WHERE (source_ref LIKE 'pagefile:%' OR source_ref LIKE 'hiberfil:%'
       OR source_ref LIKE 'swapfile:%')
  AND regexp_matches(lower(text), 'mimikatz|sekurlsa|lsadump|secretsdump|lsass')
