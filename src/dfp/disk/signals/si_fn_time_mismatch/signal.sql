-- SI vs FN creation-time mismatch beyond 48h: timestomping indicator.
SELECT entity_id,
       'timestomp: SI/FN creation time mismatch on ' || path AS summary,
       json_object('path', path, 'si_crtime', si_crtime, 'fn_crtime', fn_crtime) AS detail
FROM file_record
WHERE si_crtime IS NOT NULL AND fn_crtime IS NOT NULL
  AND abs(date_diff('millisecond', si_crtime, fn_crtime)) > 172800000
