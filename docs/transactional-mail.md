# Transactional email

Istrust sends email codes and recovery links through the SMTP relay selected by the operator. Run the web application and `python -m app.mail_worker` against the same database with the same encryption keys. The worker checks the token immediately before opening the SMTP connection. It clears encrypted message content after a terminal delivery outcome.

## Local delivery

Start Mailpit for development. Its default listeners use port 1025 for SMTP and 8025 for the inbox. Keep the inbox on loopback or a private test network. Set `SMTP_HOST` to the Mailpit service name on a shared container network, or to `127.0.0.1` when exposing both services on the same development computer.

```dotenv
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_TLS_MODE=none
SMTP_FROM=accounts@example.test
```

Enable the email-code or password method in the authentication settings. Request a code or a password reset for a test account. Open the local inbox to complete the usual confirmation. A repeat confirmation with a consumed code or link is rejected.

## Production relay

| Setting | Meaning |
| --- | --- |
| `SMTP_HOST`, `SMTP_PORT` | Relay hostname and port. Common relay ports are 587 for STARTTLS and 465 for implicit TLS. |
| `SMTP_TLS_MODE` | Select `starttls` or `implicit_tls`. The development option `none` accepts local delivery without credentials. |
| `SMTP_TLS` | Existing configurations retain `true` for STARTTLS and `false` for plaintext development delivery. When both TLS settings are explicit, they must agree on whether TLS is required. |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | Optional paired credentials. Keep the password in the deployment's secret store. |
| `SMTP_FROM` | Sender address authorized by the relay. |
| `SMTP_PRIVATE_RELAY_ALLOWLIST` | Comma-separated CIDRs for a trusted internal production relay. Public relay addresses are supported by default. |

The SMTP client verifies the certificate and hostname with the local trust store before authentication. A failed or unavailable TLS negotiation aborts delivery. Configure the issuing CA in the deployment trust store when using an internal relay.

A superadministrator can also verify a draft in the mail settings and publish it. A published revision takes precedence over environment settings. A broken reference or missing secret on that revision stops delivery through it. Re-select the environment source explicitly to use it again.

## Readiness and delivery

`GET /ready` reports the active mail source status, whether mail is required, and whether the worker has a fresh heartbeat. The check reads local configuration and delivery evidence. It does not send messages. `mail_environment_unverified` identifies a configured environment relay. For an end-to-end check, request a code or send a controlled test from the administration console.

Production readiness returns 503 when a required mail transport or worker is unavailable. Email codes, magic links, password recovery, email verification, open registration and already queued work can require mail. An installation using other login methods with no mail requirement can serve them while the response reports the mail diagnostic.

An observed relay connection, TLS or authentication failure appears as `mail_transport_failed` for the affected configuration. A successful delivery clears the observation. A fault last seen more than 15 minutes ago expires. A rejection of an individual recipient does not mark the relay down. Temporary delivery failures follow the outbox retry schedule within token expiry. A lost final SMTP response leaves an uncertain message for operator review and prevents automatic resending.
