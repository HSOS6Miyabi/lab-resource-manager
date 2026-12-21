WITH memberships AS MATERIALIZED (
  SELECT user_id, group_id FROM group_resource_access WHERE resource_id=$1
), eligible AS MATERIALIZED (
  SELECT u.id,u.username,u.uid_number,u.gid_number,COALESCE(u.shell,s.default_shell) AS effective_shell,u.home_directory,u.auth_epoch
  FROM users u JOIN effective_grants g ON g.user_id=u.id AND g.resource_id=$1
  CROSS JOIN settings s
  WHERE s.id=1 AND u.uid_number IS NOT NULL AND u.gid_number IS NOT NULL AND u.state='active'
    AND (u.expires_on IS NULL OR u.expires_on >= (now() AT TIME ZONE 'UTC')::date)
), unix_members AS (
  SELECT p.id AS user_id,lg.gid_number,lg.name
  FROM eligible p JOIN directory_groups lg ON lg.provenance<>'resource_group'
   AND (lg.gid_number=p.gid_number OR lg.member_uids ? p.username)
  UNION
  SELECT m.user_id,d.gid_number,d.name
  FROM memberships m JOIN directory_group_imports i ON i.group_id=m.group_id
  JOIN directory_groups d ON d.gid_number=i.gid_number
  WHERE d.name IN ('users','lab','use_server','vip','externs','noob')
  UNION
  SELECT m.user_id,d.gid_number,d.name
  FROM memberships m JOIN resource_groups g ON g.id=m.group_id
  JOIN directory_groups d ON d.gid_number=g.posix_gid
), unix_groups AS (
  SELECT user_id,jsonb_agg(jsonb_build_object('name',name,'gid_number',gid_number) ORDER BY gid_number) AS groups
  FROM unix_members GROUP BY user_id
), keys AS (
  SELECT k.user_id,array_agg(k.public_key ORDER BY k.id) AS public_keys
  FROM ssh_keys k JOIN eligible p ON p.id=k.user_id GROUP BY k.user_id
)
SELECT jsonb_build_object(
  'id',p.id,'credential_epoch',p.auth_epoch,'username',p.username,'uid_number',p.uid_number,
  'gid_number',p.gid_number,'shell',p.effective_shell,'directory_home',p.home_directory,
  'unix_groups',coalesce(g.groups,'[]'::jsonb),'ssh_public_keys',coalesce(k.public_keys,'{}'))
FROM eligible p LEFT JOIN unix_groups g ON g.user_id=p.id LEFT JOIN keys k ON k.user_id=p.id
ORDER BY p.id
