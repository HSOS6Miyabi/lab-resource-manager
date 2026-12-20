-- Changes to real membership/association create fresh visibility boundaries.
-- A report may arrive after either changed; never infer its former scope.
ALTER TABLE users ADD COLUMN IF NOT EXISTS resource_log_scope_since TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp();
ALTER TABLE resource_departments ADD COLUMN IF NOT EXISTS resource_log_associated_since TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp();
CREATE OR REPLACE FUNCTION stamp_resource_login_scope() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.role IS DISTINCT FROM NEW.role
    OR lab_membership(OLD.role,OLD.department_id) IS DISTINCT FROM lab_membership(NEW.role,NEW.department_id)
    OR OLD.lab_id IS DISTINCT FROM NEW.lab_id THEN
  NEW.resource_log_scope_since:=statement_timestamp();
 END IF;
 RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS stamp_resource_login_scope ON users;
CREATE TRIGGER stamp_resource_login_scope BEFORE UPDATE OF role,department_id,lab_id ON users
FOR EACH ROW EXECUTE FUNCTION stamp_resource_login_scope();

CREATE TABLE IF NOT EXISTS resource_login_retention (
    id INT PRIMARY KEY CHECK (id=1),
    days INT NOT NULL DEFAULT 90 CHECK (days BETWEEN 1 AND 3650)
);
INSERT INTO resource_login_retention(id) VALUES (1) ON CONFLICT DO NOTHING;

-- IDs and names are historical snapshots, not cascading foreign keys.
-- Host reports are always bound to authoritative resource and account rows.
CREATE TABLE IF NOT EXISTS resource_login_events (
    id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    user_id BIGINT,
    username TEXT,
    user_department_id BIGINT,
    user_lab_id BIGINT,
    resource_id BIGINT NOT NULL,
    resource_name TEXT NOT NULL,
    resource_kind TEXT NOT NULL CHECK (resource_kind IN ('server','application')),
    source TEXT NOT NULL CHECK (source IN ('pam','sso_gate')),
    kind TEXT NOT NULL CHECK (kind IN ('session','authentication','authorization')),
    result TEXT NOT NULL CHECK (result IN ('success','allowed','denied')),
    service TEXT NOT NULL,
    source_ip INET,
    event_id TEXT,
    CHECK ((kind='session') = (result='success')),
    CHECK ((kind='session') = (event_id IS NOT NULL)),
    CHECK ((user_id IS NULL) = (username IS NULL)),
    CHECK (kind<>'session' OR (user_id IS NOT NULL AND source='pam'))
);
CREATE UNIQUE INDEX IF NOT EXISTS resource_login_event_replay
 ON resource_login_events(resource_id,source,event_id) WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS resource_login_by_time
 ON resource_login_events(occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_by_user
 ON resource_login_events(user_id,occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_by_department
 ON resource_login_events(user_department_id,occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_by_lab
 ON resource_login_events(user_department_id,user_lab_id,occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS resource_login_pam_legacy_retention
 ON audit(occurred_at,id) WHERE action IN ('host.pam.allowed','host.pam.denied');

ALTER TABLE resource_login_events ADD COLUMN IF NOT EXISTS occurrences bigint NOT NULL DEFAULT 1 CHECK (occurrences>0);
ALTER TABLE resource_login_events ADD COLUMN IF NOT EXISTS first_occurred_at timestamptz;
CREATE INDEX IF NOT EXISTS pam_recent ON resource_login_events(resource_id,user_id,kind,result,occurred_at DESC)
 WHERE source='pam' AND event_id IS NULL;

ALTER TABLE audit ADD COLUMN IF NOT EXISTS login_event_id bigint;
CREATE UNIQUE INDEX IF NOT EXISTS audit_login_event ON audit(login_event_id) WHERE login_event_id IS NOT NULL;
ALTER TABLE audit ADD COLUMN IF NOT EXISTS source_ip inet, ADD COLUMN IF NOT EXISTS client text;
ALTER TABLE resource_login_events ADD COLUMN IF NOT EXISTS client text;
-- Aggregate only overlapping PAM intervals. Raw receipts remain authoritative.
CREATE INDEX IF NOT EXISTS audit_recent ON audit(occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS pam_pair ON resource_login_events(resource_id,user_id,occurred_at,id)
 WHERE source='pam' AND user_id IS NOT NULL;

CREATE OR REPLACE VIEW pam_intervals AS
 SELECT e.id,e.resource_id,e.user_id,e.occurred_at,
        coalesce(e.first_occurred_at,e.occurred_at) AS started,e.occurrences,
        jsonb_build_array(e.username,e.user_department_id,e.user_lab_id,
              e.resource_name,e.resource_kind,e.kind,e.result,e.service,e.source_ip,e.client,
              a.department_id,coalesce(e.first_occurred_at,e.occurred_at)>=rd.resource_log_associated_since,
              coalesce(e.first_occurred_at,e.occurred_at)>=u.resource_log_scope_since) AS series
 FROM resource_login_events e
 LEFT JOIN audit a ON a.login_event_id=e.id
 LEFT JOIN users u ON u.id=e.user_id
 LEFT JOIN resource_departments rd ON rd.resource_id=e.resource_id AND rd.department_id=e.user_department_id
 WHERE e.source='pam' AND e.user_id IS NOT NULL;

CREATE OR REPLACE VIEW pam_recomputed AS
 WITH spans AS (
   SELECT *,max(occurred_at) OVER (PARTITION BY resource_id,user_id,series ORDER BY started,id
           ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS previous_end
   FROM pam_intervals
 ), runs AS (
   SELECT *,count(*) FILTER (WHERE started > previous_end + interval '5 minutes')
          OVER (PARTITION BY resource_id,user_id,series ORDER BY started,id ROWS UNBOUNDED PRECEDING) AS run_id
   FROM spans
 )
 SELECT min(id) AS id, resource_id,user_id,max(occurred_at) AS occurred_at,
        min(started) AS first_occurred_at,sum(occurrences)::bigint AS occurrences
 FROM runs GROUP BY resource_id,user_id,series,run_id;

DO $$
BEGIN
 IF to_regclass('public.pam_rollups') IS NULL THEN
   CREATE TABLE pam_rollups (
     id bigint PRIMARY KEY,resource_id bigint NOT NULL,user_id bigint NOT NULL,
     occurred_at timestamptz NOT NULL,first_occurred_at timestamptz NOT NULL,
     occurrences bigint NOT NULL CHECK (occurrences>0)
   );
 END IF;
END $$;
CREATE INDEX IF NOT EXISTS pam_run_lookup ON pam_rollups(resource_id,user_id,occurred_at DESC);
CREATE INDEX IF NOT EXISTS pam_run_recent ON pam_rollups(occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS pam_run_user ON pam_rollups(user_id,occurred_at DESC,id DESC);
-- The materialized summary depends on mutable authority. Revisions change in
-- the authority transaction: kind 1 for a user, kind 2 for a resource.
CREATE TABLE IF NOT EXISTS pam_scope_revisions (
 scope_kind smallint NOT NULL CHECK(scope_kind IN (1,2)),
 scope_id bigint NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 PRIMARY KEY(scope_kind,scope_id)
);
DO $$
BEGIN
 IF to_regclass('public.pam_rollup_pair_state') IS NULL THEN
   CREATE TABLE pam_rollup_pair_state (
     resource_id bigint NOT NULL,user_id bigint NOT NULL,
     user_generation bigint NOT NULL,resource_generation bigint NOT NULL,
     PRIMARY KEY(resource_id,user_id)
   );
   -- Never bless pre-existing f7 summaries: their authority may already be stale.
   LOCK TABLE resource_login_events IN SHARE ROW EXCLUSIVE MODE;
   TRUNCATE pam_rollups;
   WITH rebuilt AS (INSERT INTO pam_rollups SELECT * FROM pam_recomputed RETURNING resource_id,user_id)
   INSERT INTO pam_rollup_pair_state
   SELECT DISTINCT b.resource_id,b.user_id,coalesce(u.generation,0),coalesce(r.generation,0)
   FROM rebuilt b
   LEFT JOIN pam_scope_revisions u ON u.scope_kind=1 AND u.scope_id=b.user_id
   LEFT JOIN pam_scope_revisions r ON r.scope_kind=2 AND r.scope_id=b.resource_id;
 END IF;
END $$;
CREATE INDEX IF NOT EXISTS pam_pair_state_user ON pam_rollup_pair_state(user_id,user_generation,resource_id);

CREATE OR REPLACE FUNCTION bump_pam_user_scope() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE principal bigint;
BEGIN
 IF TG_OP='DELETE' THEN principal:=OLD.id;
 ELSE principal:=NEW.id; END IF;
 -- An unused ID has no cached basis, unlike a restored historic identity.
 IF TG_OP='INSERT' AND NOT EXISTS (SELECT 1 FROM pam_rollup_pair_state WHERE user_id=principal)
    AND NOT EXISTS (SELECT 1 FROM pam_scope_revisions WHERE scope_kind=1 AND scope_id=principal) THEN
   RETURN NULL;
 END IF;
 INSERT INTO pam_scope_revisions VALUES(1,principal,1)
 ON CONFLICT(scope_kind,scope_id) DO UPDATE SET generation=pam_scope_revisions.generation+1;
 RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER bump_pam_user_boundary AFTER UPDATE ON users FOR EACH ROW
 WHEN(OLD.resource_log_scope_since IS DISTINCT FROM NEW.resource_log_scope_since)
 EXECUTE FUNCTION bump_pam_user_scope();
CREATE OR REPLACE TRIGGER bump_pam_user_identity AFTER INSERT OR DELETE ON users FOR EACH ROW
 EXECUTE FUNCTION bump_pam_user_scope();

CREATE OR REPLACE FUNCTION bump_pam_association_scope() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE previous_host bigint; next_host bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN previous_host:=OLD.resource_id; END IF;
 IF TG_OP<>'DELETE' THEN next_host:=NEW.resource_id; END IF;
 IF TG_OP='UPDATE' AND OLD.resource_id=NEW.resource_id AND OLD.department_id=NEW.department_id
   AND OLD.resource_log_associated_since=NEW.resource_log_associated_since THEN RETURN NULL; END IF;
 INSERT INTO pam_scope_revisions
 SELECT 2,id,1 FROM (SELECT previous_host AS id UNION SELECT next_host) keys WHERE id IS NOT NULL ORDER BY id
 ON CONFLICT(scope_kind,scope_id) DO UPDATE SET generation=pam_scope_revisions.generation+1;
 RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER bump_pam_association_boundary AFTER INSERT OR UPDATE OR DELETE ON resource_departments
 FOR EACH ROW EXECUTE FUNCTION bump_pam_association_scope();

CREATE OR REPLACE VIEW pam_activity AS
 WITH stale AS MATERIALIZED (
   SELECT p.resource_id,p.user_id FROM pam_scope_revisions v JOIN pam_rollup_pair_state p ON p.user_id=v.scope_id
   WHERE v.scope_kind=1 AND p.user_generation<>v.generation
   UNION
   SELECT p.resource_id,p.user_id FROM pam_scope_revisions v JOIN pam_rollup_pair_state p ON p.resource_id=v.scope_id
   WHERE v.scope_kind=2 AND p.resource_generation<>v.generation
 )
 SELECT p.id,p.occurred_at,p.first_occurred_at,p.occurrences,p.resource_id,p.user_id FROM pam_rollups p
 WHERE NOT EXISTS(SELECT 1 FROM stale s WHERE s.resource_id=p.resource_id AND s.user_id=p.user_id)
 UNION ALL
 SELECT p.id,p.occurred_at,p.first_occurred_at,p.occurrences,s.resource_id,s.user_id
 FROM stale s CROSS JOIN LATERAL (
   -- Keep the pair predicate within the partitioned window. No stale pairs
   -- means no execution of the exact branch.
   SELECT * FROM pam_recomputed WHERE resource_id=s.resource_id AND user_id=s.user_id OFFSET 0
 ) p;

CREATE OR REPLACE FUNCTION rebuild_pam_pair(r bigint,u bigint) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(73249,(r % 2147483647)::int);
 DELETE FROM pam_rollups WHERE resource_id=r AND user_id=u;
 -- The summary and basis share one snapshot; a later change leaves it stale.
 WITH exact AS MATERIALIZED (SELECT * FROM pam_recomputed WHERE resource_id=r AND user_id=u),
      rebuilt AS (INSERT INTO pam_rollups SELECT * FROM exact)
 INSERT INTO pam_rollup_pair_state
 SELECT r,u,
   coalesce((SELECT generation FROM pam_scope_revisions WHERE scope_kind=1 AND scope_id=u),0),
   coalesce((SELECT generation FROM pam_scope_revisions WHERE scope_kind=2 AND scope_id=r),0)
 WHERE EXISTS(SELECT 1 FROM exact)
 ON CONFLICT(resource_id,user_id) DO UPDATE
 SET user_generation=excluded.user_generation,resource_generation=excluded.resource_generation;
 IF NOT FOUND THEN DELETE FROM pam_rollup_pair_state WHERE resource_id=r AND user_id=u; END IF;
END $$;

CREATE OR REPLACE FUNCTION apply_single_pam_rollup(current_event resource_login_events,
 previous_event resource_login_events,event_op text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
 incoming pam_intervals%ROWTYPE;
 current_run pam_rollups%ROWTYPE;
 first_id bigint := current_event.id;
 run_start timestamptz := coalesce(current_event.first_occurred_at,current_event.occurred_at);
 run_end timestamptz := current_event.occurred_at;
 total bigint := current_event.occurrences;
BEGIN
 IF current_event.source<>'pam' OR current_event.user_id IS NULL THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(73249,(current_event.resource_id % 2147483647)::int);
 IF NOT EXISTS (
   SELECT 1 FROM pam_rollup_pair_state b WHERE b.resource_id=current_event.resource_id AND b.user_id=current_event.user_id
     AND b.user_generation=coalesce((SELECT generation FROM pam_scope_revisions WHERE scope_kind=1 AND scope_id=current_event.user_id),0)
     AND b.resource_generation=coalesce((SELECT generation FROM pam_scope_revisions WHERE scope_kind=2 AND scope_id=current_event.resource_id),0)
 ) THEN
   PERFORM rebuild_pam_pair(current_event.resource_id,current_event.user_id);
   RETURN;
 END IF;
 -- Incremental writers do not change the basis. A racing authority update
 -- therefore keeps this pair invalid until a real event rebuilds it.
 IF event_op='UPDATE' THEN
   IF (to_jsonb(previous_event)-ARRAY['occurrences','occurred_at','first_occurred_at']) IS DISTINCT FROM
      (to_jsonb(current_event)-ARRAY['occurrences','occurred_at','first_occurred_at'])
      OR run_start<>coalesce(previous_event.first_occurred_at,previous_event.occurred_at) OR run_end<previous_event.occurred_at THEN
     PERFORM rebuild_pam_pair(current_event.resource_id,current_event.user_id);
     RETURN;
   END IF;
   total:=total-previous_event.occurrences;
 END IF;
 SELECT * INTO STRICT incoming FROM pam_intervals WHERE id=current_event.id;
 -- A delayed interval can join two previously separate runs.
 FOR current_run IN
   SELECT p.* FROM pam_rollups p JOIN pam_intervals anchor ON anchor.id=p.id
   WHERE p.resource_id=current_event.resource_id AND p.user_id=current_event.user_id
     AND p.occurred_at>=run_start-interval '5 minutes'
     AND p.first_occurred_at<=run_end+interval '5 minutes'
     AND anchor.series=incoming.series ORDER BY p.id
 LOOP
   first_id:=least(first_id,current_run.id);
   run_start:=least(run_start,current_run.first_occurred_at);
   run_end:=greatest(run_end,current_run.occurred_at);
   total:=total+current_run.occurrences;
   IF current_run.id<>first_id THEN DELETE FROM pam_rollups WHERE id=current_run.id; END IF;
 END LOOP;
 INSERT INTO pam_rollups VALUES(first_id,current_event.resource_id,current_event.user_id,run_end,run_start,total)
 ON CONFLICT (id) DO UPDATE SET occurred_at=excluded.occurred_at,
    first_occurred_at=excluded.first_occurred_at,occurrences=excluded.occurrences;
 RETURN;
END $$;
-- PostgreSQL queues AFTER row triggers until the raw statement has finished.
-- Rebuilding from one such trigger can see the rest of a bulk statement, then
-- a following row trigger would add an already-counted receipt a second time.
-- Transition tables give one exact, deduplicated summary operation per pair.
CREATE OR REPLACE FUNCTION maintain_pam_rollup_statement() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 n integer;
 current_event resource_login_events%ROWTYPE;
 previous_event resource_login_events%ROWTYPE;
 pair record;
BEGIN
 SELECT count(*) INTO n FROM (SELECT 1 FROM new_events LIMIT 2) sample;
 IF n=0 THEN RETURN NULL; END IF;
 IF n=1 THEN
   SELECT * INTO STRICT current_event FROM new_events;
   IF TG_OP='INSERT' THEN
     PERFORM apply_single_pam_rollup(current_event,NULL::resource_login_events,'INSERT');
     RETURN NULL;
   END IF;
   SELECT * INTO STRICT previous_event FROM old_events;
   IF (previous_event.id,previous_event.resource_id,previous_event.user_id,previous_event.source)
      IS NOT DISTINCT FROM
      (current_event.id,current_event.resource_id,current_event.user_id,current_event.source) THEN
     PERFORM apply_single_pam_rollup(current_event,previous_event,'UPDATE');
     RETURN NULL;
   END IF;
 END IF;
 -- Acquire existing advisory keys in the same numeric order for bulk changes.
 IF TG_OP='INSERT' THEN
   FOR pair IN SELECT * FROM (
     SELECT DISTINCT resource_id,user_id FROM new_events WHERE source='pam' AND user_id IS NOT NULL
   ) affected ORDER BY (resource_id % 2147483647)::int,resource_id,user_id
   LOOP
     PERFORM rebuild_pam_pair(pair.resource_id,pair.user_id);
   END LOOP;
 ELSE
   FOR pair IN SELECT * FROM (
     SELECT resource_id,user_id FROM new_events WHERE source='pam' AND user_id IS NOT NULL
     UNION SELECT resource_id,user_id FROM old_events WHERE source='pam' AND user_id IS NOT NULL
   ) affected ORDER BY (resource_id % 2147483647)::int,resource_id,user_id
   LOOP
     PERFORM rebuild_pam_pair(pair.resource_id,pair.user_id);
   END LOOP;
 END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS update_pam_rollup ON resource_login_events;
CREATE OR REPLACE TRIGGER insert_pam_rollup_statement AFTER INSERT ON resource_login_events
 REFERENCING NEW TABLE AS new_events FOR EACH STATEMENT EXECUTE FUNCTION maintain_pam_rollup_statement();
CREATE OR REPLACE TRIGGER update_pam_rollup_statement AFTER UPDATE ON resource_login_events
 REFERENCING OLD TABLE AS old_events NEW TABLE AS new_events
 FOR EACH STATEMENT EXECUTE FUNCTION maintain_pam_rollup_statement();

CREATE OR REPLACE FUNCTION prune_pam_rollups() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE pair record;
BEGIN
 IF TG_OP='TRUNCATE' THEN
   TRUNCATE pam_rollups,pam_rollup_pair_state;
 ELSE
   FOR pair IN SELECT * FROM (
     SELECT DISTINCT resource_id,user_id FROM removed WHERE source='pam' AND user_id IS NOT NULL
   ) affected ORDER BY (resource_id % 2147483647)::int,resource_id,user_id
   LOOP
     PERFORM rebuild_pam_pair(pair.resource_id,pair.user_id);
   END LOOP;
 END IF;
 RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER prune_pam_rollups AFTER DELETE ON resource_login_events
 REFERENCING OLD TABLE AS removed FOR EACH STATEMENT EXECUTE FUNCTION prune_pam_rollups();
CREATE OR REPLACE TRIGGER truncate_pam_rollups AFTER TRUNCATE ON resource_login_events
 FOR EACH STATEMENT EXECUTE FUNCTION prune_pam_rollups();

CREATE OR REPLACE VIEW audit_history AS
 SELECT a.id,coalesce(e.occurred_at,a.occurred_at) AS occurred_at,a.actor_id,a.action,a.target,a.department_id,
        coalesce(e.occurrences,1::bigint) AS occurrences,coalesce(e.first_occurred_at,a.occurred_at) AS first_occurred_at,
        coalesce(e.source_ip,a.source_ip) AS source_ip,coalesce(e.client,a.client) AS client
 FROM audit a LEFT JOIN resource_login_events e ON e.id=a.login_event_id
 WHERE (a.login_event_id IS NOT NULL OR a.action NOT IN ('host.pam.allowed','host.pam.denied','auth.login','auth.passkey.login','sso.login'))
   AND (e.source IS DISTINCT FROM 'pam' OR e.user_id IS NULL)
 UNION ALL
 SELECT a.id,p.occurred_at,a.actor_id,a.action,a.target,a.department_id,p.occurrences,p.first_occurred_at,
        coalesce(e.source_ip,a.source_ip),coalesce(e.client,a.client)
 FROM pam_activity p JOIN audit a ON a.login_event_id=p.id JOIN resource_login_events e ON e.id=p.id
 UNION ALL
 SELECT max(id),max(occurred_at),actor_id,action,target,department_id,count(*),min(occurred_at),source_ip,client
 FROM audit WHERE login_event_id IS NULL AND action IN ('host.pam.allowed','host.pam.denied','auth.login','auth.passkey.login','sso.login')
 GROUP BY actor_id,action,target,department_id,source_ip,client,date_bin('5 minutes',occurred_at,timestamptz '2000-01-01 00:00:00+00');

CREATE OR REPLACE VIEW resource_history AS
 SELECT id,occurred_at,user_id,username,user_department_id,user_lab_id,resource_id,resource_name,resource_kind,
        CASE WHEN source='sso_gate' AND service IN ('oidc','oauth2','saml') THEN service ELSE source END AS source,
        CASE WHEN source='sso_gate' AND kind='authentication' AND result='allowed' THEN 'issued' ELSE kind END AS kind,
        result,service,source_ip,occurrences,first_occurred_at,client
 FROM resource_login_events WHERE source<>'pam' OR user_id IS NULL
 UNION ALL
 SELECT e.id,p.occurred_at,e.user_id,e.username,e.user_department_id,e.user_lab_id,e.resource_id,e.resource_name,e.resource_kind,
        e.source,e.kind,e.result,e.service,e.source_ip,p.occurrences,p.first_occurred_at,e.client
 FROM pam_activity p JOIN resource_login_events e ON e.id=p.id AND e.user_id=p.user_id AND e.resource_id=p.resource_id;

CREATE OR REPLACE FUNCTION audit_access_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO audit(occurred_at,actor_id,action,target,login_event_id,source_ip,client)
 VALUES(NEW.occurred_at,CASE WHEN NEW.source='pam' AND NEW.result='denied' THEN NULL ELSE NEW.user_id END,
    CASE WHEN NEW.kind='session' THEN 'host.session.open'
         WHEN NEW.source='pam' THEN 'host.pam.'||NEW.result
         WHEN NEW.kind='authorization' THEN 'app.check.'||NEW.result
         ELSE 'app.'||NEW.service||'.'||NEW.result END,
    NEW.resource_id::text,NEW.id,NEW.source_ip,NEW.client);
 RETURN NEW;
END$$;
CREATE OR REPLACE TRIGGER audit_access_event AFTER INSERT ON resource_login_events
 FOR EACH ROW EXECUTE FUNCTION audit_access_event();
