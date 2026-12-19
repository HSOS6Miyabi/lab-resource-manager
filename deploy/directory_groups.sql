CREATE TABLE IF NOT EXISTS directory_group_imports (
    gid_number bigint PRIMARY KEY REFERENCES directory_groups(gid_number),
    group_id bigint NOT NULL UNIQUE REFERENCES resource_groups(id) ON DELETE CASCADE,
    source_name text NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT now()
);
CREATE TEMP TABLE eligible_members ON COMMIT DROP AS
SELECT DISTINCT g.gid_number,u.id user_id,u.department_id
FROM memberships g
CROSS JOIN LATERAL jsonb_array_elements_text(g.member_uids) m(login)
JOIN people p ON p.username=m.login
JOIN users u ON u.username=p.username AND u.uid_number=p.uid_number
WHERE u.migrated AND u.directory_managed AND u.state<>'deleted' AND u.role<>'admin';

CREATE TEMP TABLE new_groups ON COMMIT DROP AS
SELECT g.gid_number,g.name,g.description,
       CASE WHEN count(DISTINCT e.department_id)=1 THEN min(e.department_id) END department_id
FROM memberships g JOIN eligible_members e USING(gid_number)
WHERE NOT EXISTS(SELECT FROM directory_group_imports i WHERE i.gid_number=g.gid_number)
GROUP BY g.gid_number,g.name,g.description;

INSERT INTO resource_groups(name,description,department_id)
SELECT name,description,department_id FROM new_groups ORDER BY gid_number;
INSERT INTO directory_group_imports(gid_number,group_id,source_name)
SELECT g.gid_number,r.id,g.name FROM new_groups g JOIN resource_groups r USING(name);
INSERT INTO group_departments(group_id,department_id)
SELECT DISTINCT i.group_id,e.department_id FROM new_groups g
JOIN directory_group_imports i USING(gid_number) JOIN eligible_members e USING(gid_number)
WHERE e.department_id IS NOT NULL;
INSERT INTO group_members(group_id,user_id)
SELECT i.group_id,e.user_id FROM new_groups g
JOIN directory_group_imports i USING(gid_number) JOIN eligible_members e USING(gid_number);

DO $$ BEGIN
IF EXISTS(SELECT i.group_id,e.user_id FROM new_groups g
          JOIN directory_group_imports i USING(gid_number) JOIN eligible_members e USING(gid_number)
          EXCEPT SELECT group_id,user_id FROM group_members)
   OR EXISTS(SELECT FROM new_groups g JOIN directory_group_imports i USING(gid_number)
             JOIN directory_group_jobs j ON j.group_id=i.group_id)
   OR EXISTS(TABLE grants_before EXCEPT SELECT user_id,resource_id FROM effective_grants)
   OR EXISTS(SELECT user_id,resource_id FROM effective_grants EXCEPT TABLE grants_before)
THEN RAISE EXCEPTION 'Directory group membership or permission conflict'; END IF;
END $$;
