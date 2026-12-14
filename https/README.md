# Check hybrid HTTPS with Caddy

[Русский](README.ru.md) · [Operator settings](../docs/operator-configuration.md)

A compatible client can negotiate X25519MLKEM768 with [this Caddyfile](Caddyfile).
This TLS 1.3 group combines X25519 and ML-KEM-768 for key agreement.
Clients that use classical X25519 can still connect. The local sign-in demo
runs independently on loopback HTTP.

## Try it in isolation

From the repository root, use Python 3.11+ and Docker with Linux containers.

```sh
python -B https/check.py
```

The first run may download two images pinned by digest. The check starts
Caddy with its own temporary local CA, no published ports and an isolated
network namespace. Two OpenSSL clients share that namespace. They verify
the certificate chain and the name `localhost` using only the temporary
public root. No system trust settings change. The check removes its
containers after the run. It exercises the TLS endpoint only.

| Client offers | Expected value of `negotiated` |
| --- | --- |
| X25519MLKEM768 and X25519 | `X25519MLKEM768` |
| X25519 | `X25519` |

Both lines must show `"verified": true` for exit code 0. An incomplete
handshake, missing group, unexpected selection or failed certificate
verification returns a nonzero exit code. Treat `unknown` as unconfirmed.

## Use the example for a self-hosted issuer

1. Choose a stable issuer such as `https://login.example.org` and configure
   DNS for your Caddy host. Set `PUBLIC_BASE_URL` to that exact origin on
   Istrust, enable `COOKIE_SECURE` and trust only your reverse proxy addresses.
   Preserve the issuer, registered callbacks and passkey domains on upgrades.
2. Point `istrust:8080` in the Caddyfile at the private Istrust upstream on
   your deployment network. Keep the development inbox, demo and application
   port private. This example assumes a trusted local backend network.
3. Set `ISTRUST_DOMAIN` on Caddy to the hostname, e.g. `login.example.org`.
   Mount this file at `/etc/caddy/Caddyfile`, persist Caddy's data and
   configure [automatic HTTPS](https://caddyserver.com/docs/automatic-https)
   for your domain. Allow certificate validation and HTTPS traffic.
4. On staging, verify the issuer in discovery, hosted login and return to
   your application with a trusted certificate. Repeat with a classical
   client. Keep the previous proxy configuration until both flows pass.

## Confirm a real connection

For an existing proxy or CDN, use its [TLS settings](https://caddyserver.com/docs/caddyfile/directives/tls)
or the client’s connection details. Read the **negotiated key exchange group**
from a verified connection. A list of offered groups or the TLS version alone
leaves the result unknown. Record the endpoint, date, client version and
observed group separately for each segment, including any proxy-to-origin TLS.
If a provider omits this field, mark that segment as unconfirmed.

One connection says nothing about the percentage of clients using the group.
Certificate signatures, token signing and stored data need separate evidence.
