SELECT entity_id, 'executed (prefetch) forensic/attack tool: ' || filename AS summary,
  json_object('filename', filename, 'run_count', run_count, 'last_run_time',
              last_run_time) AS detail
FROM prefetch_entry
WHERE regexp_matches(lower(filename), 'mimikatz|procdump|secretsdump|pwdump|hashdump|'
  'psexec|wce|ntdsutil|vssadmin|bcdedit|wbadmin|wevtutil|nltest|rubeus|kekeo|'
  'cobalt|beacon|chisel|frpc|nc\.exe')
