# TimescaleDB database upgrade (preparation only)

The API now requires an installed TimescaleDB 2.x extension, version 2.13 or later, in its actual database. It checks before migration locks or application DDL and never installs the extension. The floor is the modern hypertable API baseline, not a claim that every server/extension release pair has been tested. Check Tiger Data’s PostgreSQL compatibility matrix for the exact installed pair. The initial compatibility fixture used PostgreSQL 18.6 and TimescaleDB 2.29.1 separately from production.

New Compose deployments use a digest-pinned official TimescaleDB PostgreSQL 17 image; LAB_TIMESCALE_IMAGE may override it with another independently verified same-major image reference; do not switch an existing data volume by editing a tag. First-run pg-init executes as DB owner, creates the extension in the application database and keeps the app role non-superuser. Existing installations and external DBs need explicit DBA-side provisioning on the approved destination database before the API is upgraded. Never point a new major PostgreSQL version at an old data volume.

## Approval and verification gates

1. Confirm approved source/target and exact PG/extension versions, preload requirements, privileges, free capacity, and migration windows. Prepare a private copy using version-supported transfer. Do not change the live instance until separately authorized.
2. Build and test against the isolated target. Verify primary/replay uniqueness, account/session permissions, SID/POSIX identity and LDAP mapping, retention, audit/log ordering and scope. Reconcile row counts and ID/sequence continuity plus schema constraints. Verify the old database without Timescale is rejected before application DDL.
3. At cutover only, stop writers or use an approved replication-and-reconciliation procedure. Verify the final delta before changing the app connection. Keep an independent recovery route per operator policy.

Raw resource events remain relational in TimescaleDB. Their sole sequence ID and replay key (resource_id,source,event_id) deliberately have no time component; mutating occurred_at during PAM coalescing and running groups across time windows must not change. Do not replace these keys with time-qualified keys or convert this table in place. No duplicate aggregate store is installed on startup; only add a separate aggregate hypertable when a measured, explicit report can use it without exposing identities or changing replay semantics.
