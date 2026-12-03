-- Signed legitimate binary running from a user-writable location.
-- Known sideloading targets: Teams, OneDrive, Zoom, AnyDesk, 7zip, WinRAR, VLC,
-- and generic signed Microsoft binaries (msiexec, regsvr32, rundll32, etc.)
-- running from non-standard paths.
SELECT p.entity_id AS entity_id,
       'DLL sideloading candidate: ' || p.name || ' from ' || p.image_path AS summary,
       json_object('name', p.name, 'pid', p.pid, 'image_path', p.image_path,
                   'cmdline', p.cmdline) AS detail
FROM process p
WHERE p.entity_id IS NOT NULL
  AND p.image_path IS NOT NULL
  AND lower(p.name) IN (
      'teams.exe', 'onedrive.exe', 'zoom.exe', 'anydesk.exe',
      'vlc.exe', '7z.exe', 'winrar.exe', 'notepad++.exe',
      'msiexec.exe', 'regsvr32.exe', 'rundll32.exe', 'mshta.exe',
      'wscript.exe', 'cscript.exe', 'installutil.exe', 'msbuild.exe',
      'update.exe', 'setup.exe', 'helper.exe', 'launcher.exe'
  )
  AND (
       lower(p.image_path) LIKE '%\temp\%'
    OR lower(p.image_path) LIKE '%\appdata\%'
    OR lower(p.image_path) LIKE '%\downloads\%'
    OR lower(p.image_path) LIKE '%\desktop\%'
    OR lower(p.image_path) LIKE '%\users\public\%'
    OR lower(p.image_path) LIKE '%\programdata\%'
  )
  AND lower(p.image_path) NOT LIKE '%\windows\%'
  AND lower(p.image_path) NOT LIKE '%\program files%'
GROUP BY p.entity_id, p.name, p.pid, p.image_path, p.cmdline
