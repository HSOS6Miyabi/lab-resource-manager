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
   INSERT INTO pam_rollups SELECT * FROM pam_recomputed;
 END IF;
END $$;
CREATE INDEX IF NOT EXISTS pam_run_lookup ON pam_rollups(resource_id,user_id,occurred_at DESC);
CREATE INDEX IF NOT EXISTS pam_run_recent ON pam_rollups(occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS pam_run_user ON pam_rollups(user_id,occurred_at DESC,id DESC);
CREATE OR REPLACE VIEW pam_activity AS
 SELECT id,occurred_at,first_occurred_at,occurrences FROM pam_rollups;

CREATE OR REPLACE FUNCTION rebuild_pam_pair(r bigint,u bigint) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(73249,(r % 2147483647)::int);
 DELETE FROM pam_rollups WHERE resource_id=r AND user_id=u;
 INSERT INTO pam_rollups SELECT * FROM pam_recomputed WHERE resource_id=r AND user_id=u;
END $$;

CREATE OR REPLACE FUNCTION maintain_pam_rollup() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 incoming pam_intervals%ROWTYPE;
 current_run pam_rollups%ROWTYPE;
 first_id bigint := NEW.id;
 run_start timestamptz := coalesce(NEW.first_occurred_at,NEW.occurred_at);
 run_end timestamptz := NEW.occurred_at;
 total bigint := NEW.occurrences;
BEGIN
 IF TG_OP='UPDATE' THEN
   IF OLD.source='pam' AND OLD.user_id IS NOT NULL AND
     (NEW.source<>'pam' OR NEW.user_id IS DISTINCT FROM OLD.user_id OR NEW.resource_id<>OLD.resource_id) THEN
     PERFORM rebuild_pam_pair(OLD.resource_id,OLD.user_id);
   END IF;
 END IF;
 IF NEW.source<>'pam' OR NEW.user_id IS NULL THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(73249,(NEW.resource_id % 2147483647)::int);
 IF TG_OP='UPDATE' THEN
   IF (to_jsonb(OLD)-ARRAY['occurrences','occurred_at','first_occurred_at']) IS DISTINCT FROM
      (to_jsonb(NEW)-ARRAY['occurrences','occurred_at','first_occurred_at'])
      OR run_start<>coalesce(OLD.first_occurred_at,OLD.occurred_at) OR run_end<OLD.occurred_at THEN
     PERFORM rebuild_pam_pair(NEW.resource_id,NEW.user_id);
     RETURN NULL;
   END IF;
   total:=total-OLD.occurrences;
 END IF;
 SELECT * INTO STRICT incoming FROM pam_intervals WHERE id=NEW.id;
 -- A delayed interval can join two previously separate runs.
 FOR current_run IN
   SELECT p.* FROM pam_rollups p JOIN pam_intervals anchor ON anchor.id=p.id
   WHERE p.resource_id=NEW.resource_id AND p.user_id=NEW.user_id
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
 INSERT INTO pam_rollups VALUES(first_id,NEW.resource_id,NEW.user_id,run_end,run_start,total)
 ON CONFLICT (id) DO UPDATE SET occurred_at=excluded.occurred_at,
    first_occurred_at=excluded.first_occurred_at,occurrences=excluded.occurrences;
 RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER update_pam_rollup AFTER INSERT OR UPDATE ON resource_login_events
 FOR EACH ROW EXECUTE FUNCTION maintain_pam_rollup();

CREATE OR REPLACE FUNCTION prune_pam_rollups() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE pair record;
BEGIN
 IF TG_OP='TRUNCATE' THEN
   TRUNCATE pam_rollups;
 ELSE
   FOR pair IN SELECT DISTINCT resource_id,user_id FROM removed
      WHERE source='pam' AND user_id IS NOT NULL ORDER BY resource_id,user_id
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
 FROM pam_activity p JOIN resource_login_events e ON e.id=p.id;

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
