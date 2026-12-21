-- Run in disposable initialized Lab Resource Manager DB only; with psql -f from this file.
-- It loads the adjacent candidate twice in one transaction, then rolls back.
\if :{?LAB_PASSWORD_POLICY_FIXTURE}
\else
\echo 'Pass -v LAB_PASSWORD_POLICY_FIXTURE=1 only on the disposable baseline fixture.'
\quit 3
\endif
BEGIN;
DO $$ BEGIN
 IF current_database() !~ '^lrm_wvm_[a-z0-9_]+$' AND current_database()<>'lab_acceptance' THEN
   RAISE EXCEPTION 'disposable fixture DB required';
 END IF;
 IF EXISTS(SELECT FROM information_schema.columns WHERE table_schema='public' AND table_name='users' AND column_name='password_last_changed_at') THEN RAISE EXCEPTION 'fresh baseline fixture (without candidate) required'; END IF;
END $$;
INSERT INTO public.users(username,real_name,password_hash,password_changed,created_at)
 VALUES('synthetic_legacy_policy_fixture','Synthetic legacy policy fixture','not-a-real-legacy-hash',true,'2019-01-01 00:00:00Z');
\ir ../src/password_policy.sql
\ir ../src/password_policy.sql
DO $$
DECLARE a timestamptz:='2026-01-01 00:00:00+00'; b timestamptz:=a+interval '24 hours';
        r record; u bigint;
BEGIN
 SELECT * INTO r FROM public.portal_password_policy_eval(false,NULL,NULL,NULL,NULL,NULL,a);
 IF r.password_change_required OR r.password_expires_at IS NOT NULL OR r.password_change_reason IS NOT NULL THEN RAISE EXCEPTION 'disabled default'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(true,NULL,NULL,NULL,NULL,NULL,a);
 IF NOT r.password_change_required OR r.password_change_reason<>'required' THEN RAISE EXCEPTION 'explicit required'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(false,a,1,a,NULL,NULL,b-interval '1 microsecond');
 IF r.password_change_required OR r.password_expires_at IS DISTINCT FROM b THEN RAISE EXCEPTION 'strict before expiry'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(false,a,1,a,NULL,NULL,b);
 IF NOT r.password_change_required OR r.password_change_reason<>'expired' OR r.password_expires_at IS DISTINCT FROM b THEN RAISE EXCEPTION 'inclusive expiry'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(false,NULL,1,a,NULL,NULL,a);
 IF r.password_change_required OR r.password_expires_at IS DISTINCT FROM b THEN RAISE EXCEPTION 'unknown uses real policy activation'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(false,a,1,a,0,NULL,b);
 IF r.password_change_required OR r.password_expires_at IS NOT NULL THEN RAISE EXCEPTION 'explicit age exemption'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(true,a,1,a,0,NULL,b);
 IF NOT r.password_change_required OR r.password_change_reason<>'required' THEN RAISE EXCEPTION 'explicit force independent of age exemption'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(false,NULL,1,a,2,b,b);
 IF r.password_change_required OR r.password_expires_at IS DISTINCT FROM b+interval '48 hours' THEN RAISE EXCEPTION 'individual age policy activation'; END IF;
 SELECT * INTO r FROM public.portal_password_policy_eval(false,NULL,1,NULL,NULL,NULL,b);
 IF NOT r.password_change_required OR r.password_change_reason<>'required' THEN RAISE EXCEPTION 'missing active-policy basis must not report normal'; END IF;
 PERFORM set_config('TimeZone','America/New_York',true);
 SELECT * INTO r FROM public.portal_password_policy_eval(false,'2026-03-07T17:00:00Z',1,a,NULL,NULL,'2026-03-08T17:00:00Z');
 IF NOT r.password_change_required OR r.password_expires_at IS DISTINCT FROM '2026-03-08T17:00:00Z'::timestamptz THEN RAISE EXCEPTION 'DST fixed elapsed hour expiry'; END IF;
 PERFORM set_config('TimeZone','UTC',true);
 IF NOT EXISTS (SELECT FROM public.users WHERE username='synthetic_legacy_policy_fixture' AND password_last_changed_at IS NULL AND NOT password_force_change AND password_changed AND created_at='2019-01-01 00:00:00Z') THEN RAISE EXCEPTION 'legacy age not preserved as unknown'; END IF;
 UPDATE public.settings SET password_max_age_days=90 WHERE id=1;
 IF NOT EXISTS (SELECT FROM public.portal_local_password_status p JOIN public.users u ON u.id=p.id WHERE u.username='synthetic_legacy_policy_fixture' AND NOT p.password_change_required AND p.password_expires_at IS NOT NULL) THEN RAISE EXCEPTION 'explicit global policy did not give unknown legacy age an activation-based deadline'; END IF;
 UPDATE public.settings SET password_max_age_days=NULL WHERE id=1;
 INSERT INTO public.users(username,real_name,password_hash,password_force_change)
 VALUES('synthetic_password_policy_fixture','Synthetic policy fixture','not-a-real-password-hash',true) RETURNING id INTO u;
 IF NOT EXISTS(SELECT FROM public.users WHERE id=u AND password_last_changed_at IS NOT NULL AND password_force_change)
 OR NOT EXISTS(SELECT FROM public.portal_local_password_status WHERE id=u AND password_change_required) THEN RAISE EXCEPTION 'new local credential timestamp/force'; END IF;
 -- Synthetic administrative reset changes the timestamp but may retain required flag.
 UPDATE public.users SET password_hash='not-a-real-reset-hash' WHERE id=u;
 IF NOT EXISTS(SELECT FROM public.users WHERE id=u AND password_force_change) THEN RAISE EXCEPTION 'admin reset did not preserve explicit force'; END IF;
 -- Model a successful verified self-change receipt with synthetic value.
 UPDATE public.users SET password_hash='not-a-real-self-change-hash',password_force_change=false WHERE id=u;
 IF EXISTS(SELECT FROM public.portal_local_password_status WHERE id=u AND password_change_required) THEN RAISE EXCEPTION 'verified self-change state not cleared'; END IF;
 UPDATE public.users SET directory_managed=true WHERE id=u;
 IF EXISTS(SELECT FROM public.portal_local_password_status WHERE id=u) THEN RAISE EXCEPTION 'directory identity included in local policy'; END IF;
END $$;
ROLLBACK;
