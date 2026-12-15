# Istrust

**One account for every app you build.** Self-hosted sign-in with OpenID Connect.

Let a customer sign in to your product, open a support ticket and check their
subscription using the same account. Istrust handles registration, sign-in
and recovery on your domain. Your apps use a standard OIDC client and your
accounts stay in your PostgreSQL database.

[Run the demo](#run-the-demo) · [Start with an AI agent](#start-with-an-ai-agent) · [Connect your app](#connect-your-app) · [По-русски](README.ru.md)

![The default Istrust sign-in page](docs/preview.png)

| What you want to do | What you get |
| --- | --- |
| Ship your first sign-in | A working app, a local inbox and a complete OIDC example in one Compose project. |
| Add another product | Single sign-on, separate client settings and a consent screen for the data each app requests. |
| Make it yours | Your name, logo and SMTP provider. English and Russian sign-in pages. |
| Give people a choice | Email codes, passwords, passkeys and optional two-factor authentication. |
| Plan your post-quantum migration | [Try a hybrid HTTPS connection](https/README.md) and verify what your own installation uses. |

## Run the demo

Try the whole round trip. A separate app sends you to Istrust, asks for your
verified email and welcomes you back. The included Mailpit inbox catches the
message locally, so you can try it before setting up a domain or mail provider.

You'll need Git, a browser and a running Docker engine with a recent Compose
plugin (`docker compose version`). The first build downloads images and dependencies.

```sh
git clone https://github.com/Isty-org/istrust.git
cd istrust
docker compose up --build --wait
```

Already in the repository or an unzipped download? Run just the last command
from the directory containing [compose.yaml](compose.yaml).

1. Open the [demo app](http://127.0.0.1:8081). Choose **Sign in with Istrust**, enter `reader@example.org` and select **Get a code**.
2. Open [Mailpit](http://mailpit.localhost:8025) in another tab. Enter the six digits from the message on the Istrust page. Use fictional data. Anyone with access to the local inbox can read test messages.
3. Review the demo registration terms, check the box and select **Create account and continue**. Review the email request and choose **Allow and sign in**.
4. Back in the demo, look for **Signed in**, your address and **Subject**, the identifier the app uses for your account.

**Try it again.** Choose **Sign out**, reopen the [demo](http://127.0.0.1:8081)
and use the same address. The app should show the same **Subject**.

[Create your first administrator](docs/local-start.md#manage-the-installation) · [Change the ports](docs/local-start.md#change-the-ports)

## Start with an AI agent

Give an agent with terminal access the repository link and this prompt.
[AGENTS.md](AGENTS.md) is the starting point for agents opening the repository.

```text
Help me run https://github.com/Isty-org/istrust locally.
Read AGENTS.md and the README. Check Docker and the ports, start
the demo with Compose, then give me the app and inbox links.
Walk me through sign-in. I'll enter the code myself.
Help me confirm that the same account returns after sign-out.
Preserve existing data and keep the demo on this computer.
```

## Connect your app

1. [Open the admin console](docs/local-start.md#manage-the-installation) and register your app with its exact callback URL.
2. Set the issuer in your OpenID Connect library to `http://localhost:8080`. Use your own client ID and callback with Authorization Code and PKCE. The [discovery document](http://localhost:8080/.well-known/openid-configuration) lists the endpoints.
3. Follow the [demo client](quickstart/rp.py) from the sign-in button to the callback. It requests `openid email`. The table shows its local settings.

| Demo setting | Value |
| --- | --- |
| Issuer | `http://localhost:8080` |
| Client ID | `local-demo` |
| Callback | `http://127.0.0.1:8081/callback` |
| PKCE method | `S256` |

For ordinary sign-in, an existing session can take the user straight back to
the app. For a sensitive action, [request a fresh sign-in](docs/local-start.md#request-a-fresh-sign-in).

## Run under your own domain

Use your own name, logo and SMTP relay. Choose which methods to offer, including
passwords, email codes and passkeys. Sign-in pages support English and Russian.

This is a **pre-release**. The demo stack is for local testing. Before going live,
plan a separate installation with HTTPS, persistent keys, backups and your own
registration documents. Start with the [operator guide](docs/operator-configuration.md).

[Registration](docs/registration-documents.md) · [Email](docs/transactional-mail.md) · [Database upgrades](docs/database-migrations.md) · [Security and support](SECURITY.md)

## Check post-quantum support

Keep the demo as it is. When you are ready to run on your own domain, choose
the parts that match your infrastructure. Existing accounts keep their sign-in methods.

| Component | What you can verify |
| --- | --- |
| HTTPS | [Run the isolated Caddy example](https/README.md) for hybrid X25519MLKEM768 and a classical client. Check the actual connection at your proxy. Certificate signatures are separate. |
| User tokens | [Try ML-DSA-44 in the demo](docs/local-start.md#try-ml-dsa-44-for-demo-id-tokens) or [choose signatures for each app](docs/user-signatures.md). ID and access tokens default to RS256. |
| Service tokens | [Enable ML-DSA-44 for a compatible service](docs/service-signatures.md). |
| Passkeys | Keep existing credentials. The browser and authenticator determine which algorithms they support. |
| Recovery | Your deployment controls backup encryption, signatures and restore checks. |

The [cryptography report](docs/crypto-observations.md) shows the scope and date of each check.
An installation without local evidence starts with unverified results.

## Stop, restart or diagnose

```sh
docker compose down
docker compose up --wait
```

The first command stops the stack and keeps your accounts and keys. The second
starts it again. For a busy port, missing email or failed callback, see the
[local guide](docs/local-start.md).

---

Built by [Isty](https://isty.ist) · [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Contribute](CONTRIBUTING.md)
