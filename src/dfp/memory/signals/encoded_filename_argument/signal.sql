WITH c AS (
  SELECT entity_id, pid, name, cmdline,
         regexp_extract(cmdline, '([A-Za-z0-9+/]{8,})\.(?:rar|zip|7z|txt|doc|docx|pdf|png|bmp|jpg|exe)\b', 1) AS stem
  FROM process
  WHERE cmdline IS NOT NULL
),
d AS (
  SELECT *, try(decode(from_base64(stem))) AS plain
  FROM c
  WHERE stem <> '' AND len(stem) % 4 = 0
)
SELECT entity_id,
       'file name is Base64 for "' || plain || '"' AS summary,
       json_object('encoded', stem, 'decoded', plain, 'pid', pid, 'process', name) AS detail
FROM d
WHERE plain IS NOT NULL AND regexp_matches(plain, '^[A-Za-z][A-Za-z0-9 _.-]{3,}$')
