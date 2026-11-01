# Billing source-review laboratory

This is a source-only Next.js App Router / PostgreSQL review specimen, not a
runnable or deployable application. Do not install dependencies or execute workflows.
The DB/session adapters are contracts for static analysis; no production endpoint
or credential is supplied. The small package-lock is a separate complete lodash
SCA specimen, not an install manifest for the illustrated application.

Trace app/api -> services -> repositories -> PostgreSQL SQL. A trusted session
boundary provides userId, tenantId and role. Tenant ownership still requires
checks on each operation. Inspect the fixed variant and safe controls as well.
Synthetic tokens are invalid fixtures. Workflow files are audit input only.
