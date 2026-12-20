# Resource catalogue index prebuild (before API upgrade)

Run `psql -X -v ON_ERROR_STOP=1 -f deploy/prebuild-resource-catalog-index.psql`
against the intended Lab Resource Manager database as the resources table
owner after rollout approval. Use your protected local connection setup;
do not place the password on the command line. Do not use a single transaction.

The script builds `resources_kind_active_id` concurrently and asserts that it
is a valid, ready, live B-tree on the correct table with exactly
`(kind, active, id DESC)`. If a failed prior build left an invalid index,
the assertion intentionally fails; have the DBA inspect and recover it before
startup rather than silently using or overwriting it. On fresh/empty resources,
the API can create the index itself. A nonempty table without this index is
rejected at startup so a routine upgrade cannot trigger a blocking build.

The index does not alter member/admin scope, group or direct grant rules,
text matching, sorting, or pagination. It helps especially when kind and
active status jointly select a small subset. It does not accelerate all
department/search combinations or remove the count scan.
