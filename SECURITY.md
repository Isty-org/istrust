# Security

## Report a concern privately

In the project repository, open **Security → Report a vulnerability**. Include
the affected version, configuration relevant to the issue, expected result,
actual result and a minimal reproduction with fictional data. Remove passwords,
addresses, tokens, cookies, keys and database contents. Keep security issues
out of public issues, discussions and pull requests.

If the private reporting button is unavailable, contact the maintainer through
the private channel published by the repository owner. Until such a channel
is available, ask the owner to enable private reporting without describing
the vulnerability. For an incident at an installation, contact its operator
directly. Operators control their own infrastructure and credentials.

## Supported versions

This source snapshot is a pre-release. The current default branch is the
maintenance target during preview. There is no production support commitment
or guaranteed backport to older snapshots. Record the Git commit you deploy.
Review changes since that commit and retest your exact build. Before
upgrading, read the [database migration guide](docs/database-migrations.md),
preserve the matching keys, and verify a restore in isolation. Restoring older
data can restore revoked credentials. Check the current revocation state before
accepting traffic.

## Deployment boundaries

The local demonstration publishes a development inbox on loopback and uses
HTTP between local services. Anyone with local inbox access can read test
codes. Use fictional data and keep those services off public networks.

For production, configure HTTPS, an exact issuer, a trusted proxy boundary,
secure cookies, explicit redirect URIs, persistent signing and encryption keys,
restricted database and Redis access, encrypted backups, and authenticated SMTP
with certificate verification. Configure the [operator](docs/operator-configuration.md)
and approve [registration documents](docs/registration-documents.md) before
collecting new account data. Review administrator roles and factor requirements
for your installation. Monitor health, delivery failures and audit events.

Resource servers must check token signatures, permitted algorithms, issuer,
audience, purpose, scope and expiry. Offline JWT validation cannot detect early
revocation by itself. Use online authorization checks for operations that require
the current account, session or consent state.

## Post-quantum coverage

Use [NIST transition guidance](https://csrc.nist.gov/pubs/ir/8547/final) to
prioritize the information you need to protect. The [HTTPS example](https/README.md)
checks key agreement for a particular connection. Certificate signatures and
other proxy hops have independent requirements. The [service signature profile](docs/service-signatures.md)
is opt-in per client. Your operators manage backup encryption, key custody and
restore tests. The [local report](docs/crypto-observations.md) displays supplied
observations only. Each deployment needs its own evidence.
