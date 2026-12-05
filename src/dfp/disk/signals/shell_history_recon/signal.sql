SELECT entity_id, 'recon command in shell history: ' || command AS summary,
  json_object('command', command, 'kind', kind) AS detail
FROM command_history
WHERE kind IN ('bash', 'zsh', 'wsl_bash')
  AND regexp_matches(command, '^(id|whoami|w|last|uname|hostname)( |$)|'
    'cat +/etc/(passwd|shadow|sudoers)|net +user|net +localgroup')
