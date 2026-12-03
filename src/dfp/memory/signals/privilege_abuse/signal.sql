SELECT COALESCE(pp.owner_entity_id, pp.entity_id) AS entity_id,
       'privilege abuse: ' || pp.privilege_name || ' on ' || pp.owner_pid AS summary,
       json_object(
         'owner_pid', pp.owner_pid,
         'privilege_name', pp.privilege_name,
         'is_enabled', pp.is_enabled,
         'attributes', pp.attributes
       ) AS detail
FROM process_privileges pp
WHERE pp.is_enabled = true
  AND lower(pp.privilege_name) IN (
    'sedebugprivilege', 'setcbprivilege', 'setakeownershipprivilege',
    'seloadriverprivilege', 'sebackupprivilege', 'serestoreprivilege'
  )
