# Service tokens with ML-DSA-44

[По-русски](service-signatures-ru.md)

This opt-in profile is only for confidential clients using `client_credentials`.
It signs the payload. Its contents remain readable. The separate
[user token profile](user-signatures.md) controls ID and user access signatures.
Keep the default for
every integration until all its resource servers can read AKP keys, pin the
selected algorithm to each key and handle the largest real header through their
entire request path. A single ML-DSA-44 signature takes 2,420 bytes before
base64url encoding. For a typical test grant the Authorization line occupied
3,555 bytes. Cookies and other headers also consume the request budget.

## Prepare a separate profile

Check **Sign-in methods → Service-to-service sign-in** at `/admin/auth-methods`
and the confidential client's `client_credentials` grant. The profile only
chooses a signature for an already permitted grant. The console can report
a configured path even when `active` is empty. Its OIDC public key link
opens the ID key set. For service ML-DSA keys use the endpoint in step 3.

Use the supported locked environment (tested with cryptography 50.0.1 and
PyJWT 2.15.1). The issuer and all of its instances need a provider with pure
ML-DSA-44 and an empty context as specified by [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
The local demo needs none of this configuration.

1. Use your platform's key management procedure to prepare a new ML-DSA-44
   pair per issuer and region. Store public SubjectPublicKeyInfo PEM and
   unencrypted PKCS#8 PEM in a dedicated, restricted, read-only service mount.
   Keep private material out of source control, logs and images. Use unique
   file names and key IDs across both sets. Use regular files without symlinks.
2. Point `JWT_MLDSA_PROFILE_FILE` at a JSON file in that directory. Replace the
   sample issuer, region, client ID and file names with your exact values.
   The issuer must match `PUBLIC_BASE_URL` without a trailing slash and the
   region must match `ACCOUNT_REGION`. Use 1–16 keys and up to 128 characters
   per key ID or client ID. Unset the variable to disable the profile after
   retirement. Empty paths are rejected.
   Publish this initial verification-only profile before enabling issuance.

```json
{
  "version": 1,
  "issuer": "https://login.example.org",
  "region": "RU",
  "keys": [
    {"kid":"svc-pq-1","public_key_file":"svc-pq-1.pub","clients":["reports"]}
  ],
  "active": {}
}
```

3. Restart after changing the environment. Check readiness and the separate
   `/.well-known/service-jwks.json` endpoint. It lists only ML-DSA public keys.
   It returns 404 with the profile disabled. Configure receivers for this exact
   issuer and both key sets during transition. Validate the key ID, algorithm,
   signature, exact issuer, audience, access type, client subject, service role,
   permissions and time limits. Refresh caches before issuing. Allow for the
   advertised 60 seconds and any longer consumer cache.
4. After a successful staging round trip, add
   `"private_key_file": "svc-pq-1.pem"` to the matching key entry, and set
   `"active": {"reports": "svc-pq-1"}`. Replace the complete manifest atomically
   on each instance. Confirm a grant and a resource request with the opted-in
   client, and repeat with an ordinary client. A broken profile stops service
   issuance and affects readiness. Investigate it before retrying.

## Rotate or roll back

To rotate, first publish the next public key alongside the current one, refresh
receivers and change the assignment in `active`. To roll back, remove that
assignment and keep the former public key and client list. Remove the private
file reference when it is no longer used for signing. Refresh all instances.
Keep verification of the old generation until every issued token has expired,
including clock allowance and receiver caches. Then retire the old key.
Never reuse a key ID for different material. Resource servers remain responsible
for current access decisions and revocation checks.
