SELECT entity_id, 'high-frequency execution (x' || run_count || '): ' || filename AS
  summary,
  json_object('filename', filename, 'run_count', run_count, 'last_run_time',
              last_run_time) AS detail
FROM prefetch_entry
WHERE run_count >= 50
  AND upper(filename) NOT IN ('SVCHOST.EXE','CSRSS.EXE','WINLOGON.EXE','LSASS.EXE',
    'SERVICES.EXE','EXPLORER.EXE','SMSS.EXE','WININIT.EXE','CONHOST.EXE',
    'DWM.EXE','RUNDLL32.EXE','WERMGR.EXE','SEARCHINDEXER.EXE','CHROME.EXE',
    'MSMPENG.EXE','SIHOST.EXE','TASKHOSTW.EXE','WMIPRVSE.EXE')
