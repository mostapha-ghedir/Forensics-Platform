SELECT p.entity_id AS entity_id,
       'software discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%wmic product%'
    OR lower(p.cmdline) LIKE '%wmic /namespace:\\\\root\\\\cimv2%'
    OR lower(p.cmdline) LIKE '%get-wmiobject win32_product%'
    OR lower(p.cmdline) LIKE '%reg query uninstall%'
    OR lower(p.cmdline) LIKE '%reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall"%'
    OR lower(p.cmdline) LIKE '%get-itemproperty uninstall%'
  )
