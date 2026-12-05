-- Content hash matched a known-bad entry.
SELECT entity_id,
       'known-bad file hash: ' || path AS summary,
       json_object('path', path, 'sha256', sha256, 'size', size,
                   'hash_set', hash_set) AS detail
FROM file_data_hash
WHERE kff_status = 'known_bad'
