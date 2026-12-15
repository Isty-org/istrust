# Choose signatures for one application

[По-русски](user-signatures-ru.md)

Start with the local demo in the distribution's `local-start.md`. You can
change the ID signature, sign in as usual and switch back to RS256. The
steps below use a self-hosted client named `pilot`. The issuer selects each
purpose independently. RS256 is the default for every client.

| Token | Verifier | Where to get ML-DSA-44 public keys |
|---|---|---|
| ID | The application handling sign-in | `/.well-known/jwks.json` alongside RSA |
| User access | Each API receiving the token | `/.well-known/user-access-jwks.json` |
| Service access | Resource server | [Separate service profile](service-signatures.md) |

Each JWT carries one signature that authenticates its contents. Claims
remain readable. The sign-in methods, consent flow, permissions and token
lifetimes stay the same. Other clients keep their assigned algorithms.

## Before publishing any keys

1. Check in staging that **all clients of the issuer** can select their RSA
   keys from a JWKS that includes AKP. Publishing the first ID key changes
   the shared set even before activation. Postpone ID publication if a
   reader fails. For an access-only trial omit the `id-1` entry below and
   leave `active.id` empty.
2. Confirm [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) support
   on every instance and at each selected receiver. Use locked dependencies.
   Try long claims through the proxy, callback and API. One extended test
   profile produced a 5,558-byte ID token and a 3,907-byte Authorization
   line with a user access token. Measure your own requests and allow for
   other headers, cookies and storage limits. The demo verifies the ID
   token on the server and keeps a session identifier in the browser.
3. Prepare distinct ML-DSA-44 pairs for each issuer, region and purpose.
   Use public SubjectPublicKeyInfo PEM and unencrypted private PKCS#8 PEM
   files in a restricted directory mounted read-only by the service. Use
   regular files without symlinks and refer to each by file name alone.
   Keep private material out of source control, images and logs.

## Publish the public keys

Set `JWT_USER_MLDSA_PROFILE_FILE` to the path of a JSON file in that directory.
Substitute your exact `PUBLIC_BASE_URL` without a trailing slash,
`ACCOUNT_REGION` and client ID. Include 1–32 keys. Each entry needs a
unique `kid` across the issuer, distinct key material, a single purpose
and a nonempty list of clients. Key and client IDs allow up to 128 characters.

```json
{
  "version": 1,
  "issuer": "https://login.example.org",
  "region": "RU",
  "keys": [
    {"kid":"id-1","purpose":"id","clients":["pilot"],"public_key_file":"id-1.pub"},
    {"kid":"api-1","purpose":"access","clients":["pilot"],"public_key_file":"api-1.pub"}
  ],
  "active": {"id": {}, "access": {}}
}
```

Restart instances after changing the environment. Check `/ready`, the
key sets and cache refresh. The issuer supplies ETags and a 60-second
lifetime. Consumers may cache longer. With no user access keys configured
their dedicated endpoint returns 404. Discovery always lists RS256 and
adds ML-DSA-44 when at least one ID assignment is active.

Pin the expected key source, purpose and algorithm at the receiver. Check
the key ID, signature, exact issuer, audience, subject, purpose and times.
Check state and nonce during sign-in. For access tokens check the user
role, permissions and current access. Continue to verify outstanding RSA
tokens during the transition.

## Activate one purpose and test rollback

1. After caches refresh add `"private_key_file": "id-1.pem"` to the `id-1`
   entry and set `"active": {"id": {"pilot": "id-1"}, "access": {}}`.
   Replace the entire file atomically on each instance. Test sign-in, repeat
   sign-in, refresh and an ordinary RS256 client. A broken profile blocks
   readiness and issuance through that profile. There is no automatic
   algorithm fallback.
2. Once all APIs are ready add `"private_key_file": "api-1.pem"` to
   `api-1` and set `active.access` to `{"pilot": "api-1"}`. Test the API
   with long claims.
3. To rotate, publish the next public key with a fresh ID, allow caches to
   refresh and change the assignment. To return to RS256 remove only that
   client's entry from the corresponding map. Remove the private file
   reference when the key is no longer used for signing.
4. Keep old public keys and client lists until all outstanding tokens
   expire, allowing for clock skew and caches. Then remove the old entries.
   When no keys remain, unset the variable and restart the service.
