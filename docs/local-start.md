# Local Istrust guide

[First sign-in](../README.md#run-the-demo) · [Agent instructions](../AGENTS.md) · [По-русски](local-start-ru.md)

## Start and check the services

Start Docker and open a terminal in the directory containing [compose.yaml](../compose.yaml).
Use a recent Compose plugin that supports `up --wait`.

```sh
docker compose version
docker compose up --build --wait
docker compose ps -a
docker compose exec -T auth python /quickstart/local.py links
```

On Windows, `.\local-up.ps1` starts the stack and prints the links. On systems with
Make, `make local-up` does the same. The first build downloads images and dependencies.
The `prepare` and `initialize` jobs should finish with exit code 0. The `auth`,
`worker`, `demo`, `postgres` and `redis` services should be healthy, and `mailpit` running.

| Open | What to do |
| --- | --- |
| [Demo app](http://127.0.0.1:8081) | Choose **Sign in with Istrust**, enter a fictional email such as `reader@example.org` and select **Get a code**. |
| [Mailpit](http://mailpit.localhost:8025) | Open the new message. Type the six digits on the Istrust page, review the terms and approve the email request. |
| [Demo app](http://127.0.0.1:8081) | The browser returns here. Check for **Signed in**, the verified address and **Subject**. |

Local users with access to Mailpit can read test messages. Use fictional data.

## Manage the installation

You can try sign-in before creating an administrator. To set up the first
administrator, run this in an interactive terminal.

```sh
docker compose exec auth python /quickstart/local.py admin
```

Choose a unique password and type it twice at the hidden prompts. Sign in to
the [console](http://localhost:8080/admin/login) as `local-admin`. Running the
command again preserves the existing administrator. The console has a separate
sign-in from the personal account.

## Change the ports

For **port is already allocated**, copy [.env.example](../.env.example) to
`.env` if it doesn't already exist. Pick free ports before creating accounts.
For example, set these values in `.env`.

```dotenv
AUTH_PORT=18080
RP_PORT=18081
MAILPIT_PORT=18025
```

Run the startup commands again and use the links printed by `local.py links`.
Keep the hostnames as printed. The issuer uses `localhost` and the demo uses
`127.0.0.1`. Once you have accounts, keep the same issuer and callback ports.

For another independent installation, use a separate directory with different
ports and a new project name, such as `docker compose -p istrust-second up --build --wait`.
Use `docker compose -p istrust-second` in place of `docker compose` for all its commands.

## Try ML-DSA-44 for demo ID tokens

The default is `RS256`. The optional profile changes only the ID token signed
for `local-demo`. Access tokens keep using RS256. Sign-in looks the same.

1. If the demo is running, run `docker compose down` to stop it and keep its
   volumes. Set `DEMO_ID_TOKEN_ALG=ML-DSA-44` in `.env`. Keep your existing
   project name and ports.
2. Run `docker compose up --build --wait`. The issuer generates a separate
   key pair once in its signing volume. The [demo client](../quickstart/rp.py)
   reads the public key from the issuer's ordinary JWKS endpoint.
3. Check `id_token_algorithm` at [demo health](http://127.0.0.1:8081/health)
   using your demo port. This shows the configured algorithm. Sign in again
   with a fictional email. **Signed in** confirms that the client verified
   the ID token with the selected algorithm. A mismatch stops sign-in.

To return to RS256, repeat these steps with `DEMO_ID_TOKEN_ALG=RS256`.
The issuer keeps the previous public key available for outstanding ID tokens.
You can reuse the same local key pair on a later trial.

## If sign-in stops

- **No email.** Check `docker compose ps -a`, then the `mail` and `mail_worker` fields at [readiness](http://localhost:8080/ready). Use the configured auth port if you changed it.
- **Sign-in did not complete.** A form may have expired, permission may have been declined or the callback URL may have changed. Check the ports and start again from the [demo](http://127.0.0.1:8081).
- **A service failed to start.** Check `docker compose logs --tail 40 initialize auth worker demo` locally. Keep raw logs and request URLs private.

### An existing demo shows `unauthorized_client`

A fresh demo enables **Sign-in for your services**. Existing installations
preserve the administrator's choice. If you want to enable this setting for
all registered applications on your local installation, follow these steps.

1. Sign in to the [console](http://localhost:8080/admin/login). [Create an administrator](#manage-the-installation) first if needed.
2. Open [your account](http://localhost:8080/admin/account). Set up **Authenticator app code** if needed and wait for the next code.
3. Open [Sign-in methods](http://localhost:8080/admin/auth-methods). Enable **Sign-in for your services** (`oauth2_oidc_provider`), enter a fresh authenticator code and choose **Save sign-in methods**. The demo works with `client_credentials` disabled.
4. Sign in again from the [demo](http://127.0.0.1:8081).

## Restart and check the account

```sh
docker compose down
docker compose up --wait
```

The demo app stores browser sessions in memory and clears them on restart.
Docker volumes keep the database, installation credentials and signing keys.
Start sign-in again and compare **Subject** with the value before the restart.
Choose **Sign out** to sign out of the demo and Istrust.

<details>
<summary>Erase a disposable installation</summary>

Use `docker compose down --volumes` only if you intend to remove this project's
accounts, database credentials and signing keys permanently. Check the project
name and directory first.

</details>

## Request a fresh sign-in

When integrating [your own app](../README.md#connect-your-app), use `prompt=login`
or `max_age=0` for a sensitive action. Sending both parameters prompts the user just once.
Use `max_age=300` to accept an authentication from the last five minutes.
With `prompt=none`, a stale sign-in returns `login_required` without opening
a form. Leave these parameters out of ordinary sign-in requests.

After validating the ID token, check that `iss` and `sub` still identify
the original account and that `auth_time` meets your time limit. Token
renewal preserves the original authentication time.
