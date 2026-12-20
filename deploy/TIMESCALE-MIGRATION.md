# TimescaleDB database upgrade

The API now requires an installed TimescaleDB 2.x extension in its actual database. Use 2.18 or later in production: the current startup probe admits 2.13+, but hypertable transition-table triggers used by the current schema require 2.18+. 2.13–2.17 are not validated or supported by this deployment procedure. The startup check runs before migration locks or application DDL and never installs the extension. This is not a claim that every supported server/extension pair has been tested. Check Tiger Data’s PostgreSQL compatibility matrix for the exact installed pair. The initial compatibility fixture used PostgreSQL 18.6 and TimescaleDB 2.29.1 separately from production.

New Compose deployments use a digest-pinned official TimescaleDB PostgreSQL 17 image; LAB_TIMESCALE_IMAGE may override it with another independently verified same-major image reference; do not switch an existing data volume by editing a tag. First-run pg-init executes as DB owner, creates the extension in the application database and keeps the app role non-superuser. Existing installations and external DBs need explicit DBA-side provisioning on the approved destination database before the API is upgraded. Never point a new major PostgreSQL version at an old data volume.

## Approval and verification gates

1. Confirm approved source/target and exact PG/extension versions, preload requirements, privileges, free capacity, and migration windows. Prepare a private copy using version-supported transfer. Do not change the live instance until separately authorized.
2. Build and test against the isolated target. Verify primary/replay uniqueness, account/session permissions, SID/POSIX identity and LDAP mapping, retention, audit/log ordering and scope. Reconcile row counts and ID/sequence continuity plus schema constraints. Verify the old database without Timescale is rejected before application DDL.
3. At cutover only, stop writers or use an approved replication-and-reconciliation procedure. Verify the final delta before changing the app connection. Keep an independent recovery route per operator policy.

## Log storage

At startup the API converts public.audit and public.resource_login_events to seven-day hypertables in the schema transaction. Schedule the first startup during a quiet period. The conversion takes exclusive table locks. Before upgrading, save a private backup of both tables, their sequences, and dependent schema, and rehearse restoration. Deploy the matching API image on every writer before restarting any instance.

Audit entries use occurred_at. Login receipts use recorded_at, initialized from the earliest known event time during migration and from statement time for new receipts. PAM can advance occurred_at across a chunk boundary while the receipt stays in its original chunk. User-facing time filters and retention use occurred_at.

The ordinary tables audit_event_keys and login_event_keys enforce global ID uniqueness, one audit entry per login receipt and one receipt per (resource_id, source, event_id). Row triggers maintain the keys in the same transaction as the log entries. Keep these tables together with their hypertables in backups and restores. Use the application retention worker for deletion so that key cleanup and PAM summaries run. Direct chunk removal bypasses row triggers.

Run backend/tests/timescale_logs.sql, backend/tests/pam_rollups.sql and backend/tests/pam_scope_revisions.sql on a disposable lrm_wvm_ database with the application schema. Verify both log tables appear in timescaledb_information.hypertables and compare raw rows, rollups and both history views with the source.
