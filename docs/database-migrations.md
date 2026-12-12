# Database migrations

The standalone service and mail worker share one database. Use PostgreSQL 16
for production and assign the service an empty, dedicated schema. Configure
`DATABASE_URL` and run these commands from the installed project directory.

```sh
alembic heads
alembic upgrade head
alembic current
```

The first public revision is `core_0001`. It creates the account, client,
session, consent, MFA, recovery, audit and transactional mail tables. A fresh
client has `is_operator_service=false`. A superadministrator can confirm the
affiliation when editing the client. The flag controls presentation.

Before updating an existing installation, take a database backup, preserve
its matching encryption and signing keys, and verify a restore to a separate
database. Run the migration with the new release before starting its API and
mail worker. Repeating `alembic upgrade head` on the same revision verifies the
structure and preserves the rows.

To prepare the first installation for review, generate its PostgreSQL script.
Set `DATABASE_URL` to a PostgreSQL URL so Alembic selects the correct dialect.

```sh
alembic upgrade head --sql > bootstrap.sql
psql -X --set ON_ERROR_STOP=1 --file bootstrap.sql
```

Select the target database using the normal libpq connection settings for
`psql`. The script checks the target namespace before its first table and runs
as one transaction. For subsequent releases use `alembic upgrade head` on the
existing database.

A refusal for an unknown migration history or a physical schema mismatch
requires an inspection of a restored copy. Compare its schema-only dump with
a clean database at the same revision. Missing constraints and changed
triggers affect enforcement even when the revision identifier matches.
The application also verifies its schema before starting in production.
