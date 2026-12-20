-- Jobs are durable. NOTIFY only wakes the scanner; no identity or job data
-- crosses the channel, and PostgreSQL releases notifications only on commit.
CREATE OR REPLACE FUNCTION lab_wake_directory_profile_queue() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF NEW.status <> 'pending' THEN RETURN NULL; END IF;
    IF TG_OP = 'UPDATE' THEN
        IF ROW(OLD.revision,OLD.status,OLD.next_try,OLD.lease_until)
            IS NOT DISTINCT FROM ROW(NEW.revision,NEW.status,NEW.next_try,NEW.lease_until) THEN
            RETURN NULL;
        END IF;
    END IF;
    PERFORM pg_notify('lab_directory_profile','');
    RETURN NULL;
END;
$$;

CREATE OR REPLACE TRIGGER lab_directory_profile_wake
AFTER INSERT OR UPDATE OF revision,status,next_try,lease_until ON directory_profile_jobs
FOR EACH ROW EXECUTE FUNCTION lab_wake_directory_profile_queue();

-- A pre-existing pending row becomes actionable when its user becomes
-- active and directory managed, even when the row itself was not touched.
CREATE OR REPLACE FUNCTION lab_wake_directory_profile_eligibility() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM directory_profile_jobs WHERE user_id=NEW.id AND status='pending') THEN
        PERFORM pg_notify('lab_directory_profile','');
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE TRIGGER lab_directory_profile_user_wake
AFTER UPDATE OF state,directory_managed ON users
FOR EACH ROW
WHEN (NEW.state='active' AND NEW.directory_managed AND
      (OLD.state IS DISTINCT FROM NEW.state OR OLD.directory_managed IS DISTINCT FROM NEW.directory_managed))
EXECUTE FUNCTION lab_wake_directory_profile_eligibility();

CREATE OR REPLACE FUNCTION lab_wake_directory_link_queue() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.next_try IS NOT DISTINCT FROM NEW.next_try THEN RETURN NULL; END IF;
    END IF;
    PERFORM pg_notify('lab_directory_links','');
    RETURN NULL;
END;
$$;

CREATE OR REPLACE TRIGGER lab_directory_links_wake
AFTER INSERT OR UPDATE OF next_try ON directory_link_jobs
FOR EACH ROW EXECUTE FUNCTION lab_wake_directory_link_queue();
