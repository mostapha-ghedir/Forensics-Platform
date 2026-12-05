SELECT entity_id, 'credential-dumping command typed: ' || command AS summary,
  json_object('command', command, 'kind', kind, 'command_time', command_time) AS detail
FROM command_history
WHERE regexp_matches(lower(command), 'mimikatz|sekurlsa|lsadump|lsass.*dump|procdump.*lsass|'
  'secretsdump|hashdump|pwdump|ntdsutil|comsvcs.*minidump|rundll32.*comsvcs')
