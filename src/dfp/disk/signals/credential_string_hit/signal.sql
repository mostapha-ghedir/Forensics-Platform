-- Password-like patterns recovered as raw strings.
SELECT entity_id,
       'credential-like string at offset ' || CAST("offset" AS VARCHAR) AS summary,
       json_object('text', text, 'offset', "offset", 'encoding', encoding) AS detail
FROM string_hit
WHERE regexp_matches(lower(text), '(password|passwd|pwd|secret|token|api_?key)[:= ]')
   OR regexp_matches(text, '^[a-zA-Z0-9_.-]{3,30}:[^ ]{6,}$')
