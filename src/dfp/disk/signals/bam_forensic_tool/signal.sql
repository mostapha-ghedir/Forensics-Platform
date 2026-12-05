SELECT entity_id, 'background execution of a forensic tool: ' || path AS summary,
  json_object('path', path, 'sid', sid) AS detail
FROM bam_entry
WHERE regexp_matches(lower(path), 'mimikatz|procdump|psexec|secretsdump|wce|pwdump|'
  'hashdump|meterpreter|cobalt|beacon|nc\.exe|netcat|frpc|chisel|plink|putty|'
  'hydra|john|hashcat|cmdkey|vssadmin|ntdsutil')
