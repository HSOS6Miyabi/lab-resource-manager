# Directory synchronization without periodic queue scans

LDAP login profiles, directory links, LDAP groups and avatar work share a
single PostgreSQL LISTEN connection. Queue changes emit an empty notification
inside the writing transaction. A rolled-back write cannot wake a worker.
Workers read the durable queue after the subscription is armed, or after a
reconnection, so PostgreSQL notifications themselves need not be durable.

An empty queue has no timer. Known retry, lease and expiry deadlines each arm
a single wait using the database clock. If an actual due row cannot be claimed
because another worker holds it, retry is bounded and backs off. Claim locks,
revision fencing and failure rollbacks remain active. This is not a scheduler
for unrelated timed housekeeping such as log retention.

Deployments must allow one long-lived PostgreSQL session for LISTEN. Use a
direct PostgreSQL connection or session pooling for this connection; a
transaction-pooling connection alone cannot hold a subscription reliably.

Database rollback statistics are cumulative. Compare before/after deltas over
the same measured period with the same worker flags. Do not reset the
production statistics or assume all rollbacks are failures (or all are idle
jobs). Observe the queue and real application errors as separate signals.
