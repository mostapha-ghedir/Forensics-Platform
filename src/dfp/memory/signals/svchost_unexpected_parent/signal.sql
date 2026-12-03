-- svchost.exe whose parent (the latest same-PID process created before it) is not services.exe
SELECT p.entity_id,
       'svchost.exe has parent ' || coalesce(par.name, '<not found>') AS summary,
       json_object('pid', p.pid, 'ppid', p.ppid, 'parent', par.name) AS detail
FROM process p
LEFT JOIN process par
  ON par.pid = p.ppid
 AND (par.create_time IS NULL OR p.create_time IS NULL OR par.create_time <= p.create_time)
WHERE lower(p.name) = 'svchost.exe'
  AND lower(coalesce(par.name, '')) <> 'services.exe'
