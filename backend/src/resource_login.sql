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
-- Session receipts retain their replay IDs. Build runs in event time so
-- delayed delivery and retries cannot inflate the displayed totals.
CREATE OR REPLACE VIEW pam_activity AS
 WITH scoped AS (
   SELECT e.id, e.occurred_at, coalesce(e.first_occurred_at,e.occurred_at) AS started,
          e.occurrences,
          ROW(e.user_id,e.username,e.user_department_id,e.user_lab_id,e.resource_id,
              e.resource_name,e.resource_kind,e.kind,e.result,e.service,e.source_ip,e.client,
              a.department_id,coalesce(e.first_occurred_at,e.occurred_at)>=rd.resource_log_associated_since,
              coalesce(e.first_occurred_at,e.occurred_at)>=u.resource_log_scope_since) AS series
   FROM resource_login_events e
   LEFT JOIN audit a ON a.login_event_id=e.id
   LEFT JOIN users u ON u.id=e.user_id
   LEFT JOIN resource_departments rd ON rd.resource_id=e.resource_id AND rd.department_id=e.user_department_id
   WHERE e.source='pam' AND e.user_id IS NOT NULL
 ), spans AS (
   SELECT *,max(occurred_at) OVER (PARTITION BY series ORDER BY started,id
           ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS previous_end
   FROM scoped
 ), runs AS (
   SELECT *,count(*) FILTER (WHERE started > previous_end + interval '5 minutes')
          OVER (PARTITION BY series ORDER BY started,id ROWS UNBOUNDED PRECEDING) AS run_id
   FROM spans
 )
 SELECT min(id) AS id,max(occurred_at) AS occurred_at,min(started) AS first_occurred_at,
        sum(occurrences)::bigint AS occurrences
 FROM runs GROUP BY series,run_id;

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
 VALUES(NEW.occurred_at,NEW.user_id,
    CASE WHEN NEW.kind='session' THEN 'host.session.open'
         WHEN NEW.kind='authorization' THEN 'app.check.'||NEW.result
         ELSE 'app.'||NEW.service||'.'||NEW.result END,
    NEW.resource_id::text,NEW.id,NEW.source_ip,NEW.client);
 RETURN NEW;
END$$;
CREATE OR REPLACE TRIGGER audit_access_event AFTER INSERT ON resource_login_events
 FOR EACH ROW WHEN (NEW.source='sso_gate' OR NEW.kind='session') EXECUTE FUNCTION audit_access_event();
