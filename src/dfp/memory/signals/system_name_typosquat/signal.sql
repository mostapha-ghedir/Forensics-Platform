WITH t(target) AS (
  VALUES ('svchost.exe'), ('lsass.exe'), ('csrss.exe'), ('services.exe'), ('winlogon.exe'),
         ('explorer.exe'), ('smss.exe'), ('wininit.exe'), ('spoolsv.exe'), ('taskhost.exe')
)
SELECT p.entity_id,
       lower(p.name) || ' resembles ' || t.target AS summary,
       json_object('name', p.name, 'resembles', t.target, 'pid', p.pid) AS detail
FROM process p
JOIN t ON levenshtein(lower(p.name), t.target) = 1
WHERE lower(p.name) NOT IN (SELECT target FROM t)
  AND lower(p.name) NOT IN ('taskhostw.exe', 'taskhostex.exe')
