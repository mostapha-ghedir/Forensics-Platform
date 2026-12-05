SELECT entity_id, 'forensic tool crashed: ' || coalesce(app_path, app_name) AS summary,
  json_object('app_path', app_path, 'event_time', event_time) AS detail
FROM wer_report
WHERE regexp_matches(lower(coalesce(app_path, '') || coalesce(app_name, '')),
  'mimikatz|procdump|secretsdump|pwdump|rubeus|kekeo|cobalt|beacon|psexec')
