-- Found by pool scanning (psscan) AND by thread scanning (thrdscan) but NOT linked in the active
-- process list (pslist): the classic sign of a process unlinked from the list (DKOM).
-- Deliberately ignores `csrss`: system processes that predate csrss are normally absent from it.
-- thrdscan corroborates that the process is still alive: terminated processes can linger in the
-- pool (psscan) but have no threads left to scan.
SELECT v.owner_entity_id AS entity_id,
       'in psscan and thrdscan but not in pslist' AS summary,
       json_object('pslist', v.pslist, 'psscan', v.psscan, 'csrss', v.csrss,
                   'thrdscan', v.thrdscan) AS detail
FROM process_visibility v
WHERE v.owner_entity_id IS NOT NULL
  AND coalesce(v.psscan, false) AND coalesce(v.thrdscan, false) AND NOT coalesce(v.pslist, false)
