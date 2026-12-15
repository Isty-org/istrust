# Read the cryptography report

[По-русски](crypto-observations-ru.md)

Sign in as a superadministrator and open **Overview → Signing keys → Post-quantum protection**.
You can also open **Security → Cryptography** at `/admin/crypto`.
The badge on the overview describes one token check. The key ID and RS256 label describe the default signing configuration.

For each application, an operator can enable ML-DSA-44 independently for
[ID tokens, user access tokens](user-signatures.md) and
[service access tokens](service-signatures.md). The token signature row shows which
profiles are configured. The report accepts one `jwt` entry per installation. Use it
for one token type issued to one application. Keep other results separately.

Expand a row with a click or the Enter key. It shows the scope of a check, available options,
where the choice is made, and what to check next. When a result is available, the row shows its
source and UTC timestamp. Each result applies to one observation. A hybrid exchange on one
connection says nothing about other clients or the certificate signature.

## Connect a local report

This step is optional. Sign-in and the local demo work without a report.

1. Use a dedicated local directory for a single installation. Have a trusted process write a
   UTF-8 JSON file of at most 8,192 bytes there. Record only checks you performed. Omit
   unmeasured components. Leave out user data, hostnames, key material, tokens and logs.
2. Give the web application read-only access to the directory. For a container, mount the
   directory read-only. Set `CRYPTO_OBSERVATIONS_FILE` in the web application environment
   to the path visible to that process, for example `/reports/crypto.json`.
3. Restart the web application after changing its environment. For subsequent updates, write
   a complete file alongside the old one and replace it atomically. Reload the console page.
   Opening the page only reads the local file. It never starts checks against other services.

### Check the setup

The following deliberately expired example is for a test installation. Set `region` to
the installation’s `ACCOUNT_REGION` value, either `RU` (default) or `INT`. Keep the example
timestamp to verify the **Check expired** state. The other rows should say **Not verified**.

```json
{
  "version": 1,
  "region": "RU",
  "observations": [
    {"component": "tls", "source": "client", "result": "hybrid", "checked_at": "2025-01-02T12:34:56Z"}
  ]
}
```

Replace the example with your own observations. Use UTC timestamps in the exact format
`YYYY-MM-DDTHH:MM:SSZ`. Publish at most one entry per component. Use the field names and
values shown here. All components also accept `failed` for a check that ran and failed.

| Component | Source | Result | What was checked |
| --- | --- | --- | --- |
| `tls` | `client`, `operator` | `hybrid`, `classic` | Negotiated key exchange on one connection |
| `certificate` | `client`, `operator` | `classic`, `post_quantum` | Signature of one HTTPS certificate |
| `jwt` | `issuer` | `classic`, `post_quantum` | Signature of one application's ID token, user access token or service access token |
| `passkey` | `device` | `classic`, `post_quantum` | One passkey on one device |
| `backup` | `operator`, `restore` | `classic`, `hybrid` | Encryption of one archive |
| `manifest` | `operator`, `restore` | `classic`, `post_quantum` | Signature on one archive manifest |
| `restore` | `restore` | `verified` | Successful isolated recovery and data comparison |

## Interpret the status

- **Not verified** means there is no observation for this component. Check whether the file
  is configured and the entry is present.
- **Report unavailable** means the application could not read the file. Check the path,
  mount and read permissions inside the deployment.
- **Conflicting data** means the report or an entry failed validation. Check the region,
  structure, clock, duplicate entries and agreement with the configured signing profile.
  A `post_quantum` result for `jwt` requires at least one ML-DSA profile to be
  configured. Verify the actual token before reporting the result.
  An invalid file can affect the entire report.
- **Check expired** means at least 24 hours have passed since the check. The original time
  remains visible. Repeat the check before publishing a new timestamp.
- **Check failed** means the reporting process recorded a failed check. Review the original
  result with the operator responsible for that component.

The report is informational. It changes no settings, issues no keys and has no effect on sign-in.
