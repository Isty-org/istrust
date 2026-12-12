# Help someone try Istrust

Istrust is a self-hosted sign-in service. For a first look, the goal is a
successful round trip from a local demo app through Istrust and back to that app.
Use the person's language. Start with the [English](README.md) or
[Russian](README.ru.md) walkthrough.

If someone shares just the repository link, briefly explain what the demo does
and offer to run it locally, show the integration example or help connect their
app. A link on its own leaves that choice open. If they already asked you to
run the demo, proceed with the steps below.

## Run the demo locally

1. Use the checkout containing this file and [compose.yaml](compose.yaml).
   If needed, clone the supplied repository into a new directory. Work on the
   machine where the person can open a browser. In a remote workspace, explain
   where loopback points and provide the local commands. Keep the demo local.
2. Check `docker compose version` and `docker info --format '{{.ServerVersion}}'`.
   The Compose plugin needs `up --wait`. If Docker is missing or stopped, give
   the person the next step for their system.
3. Check for an existing `istrust-local` project with `docker compose ls -a`
   and inspect `docker compose ps -a` in the checkout. Reuse an existing demo
   only when it belongs to this installation. Preserve any existing `.env`,
   project name, volumes and ports. For a new demo, check ports 8080, 8081
   and 8025 first. If busy, follow the [port guide](docs/local-start.md#change-the-ports).
   Use a distinct project name for another installation and keep it for every command.
4. From the repository root run the following commands. A first build needs
   network access to download images and packages.

   ```sh
   docker compose up --build --wait
   docker compose ps -a
   docker compose exec -T auth python /quickstart/local.py links
   ```

5. Expect `prepare` and `initialize` to exit with code 0. Check that `postgres`,
   `redis`, `auth`, `worker` and `demo` are healthy and `mailpit` is running.
   Give the person clickable links for the demo and inbox from the command
   output. Keep `127.0.0.1`, `localhost` and `mailpit.localhost` distinct.
6. Walk them through **Sign in with Istrust** using a fictional address.
   Ask them to choose **Get a code**.
   Have them read Mailpit and enter the six digits directly on the Istrust
   page, review the terms and approve sharing the test email. Ask whether
   **Signed in** and **Subject** appear in the demo. After **Sign out**, they
   can reopen the demo and compare **Subject** for the same address locally.
   They can confirm the match without sharing the identifier.
7. Report what actually ran, what the person confirmed and any remaining step.
   Leave the demo available to try. Explain that `docker compose down` stops
   it while preserving accounts and keys, and `docker compose up --wait` restarts it.

## Keep the person in control

- If they want an administrator, give them the [interactive command](docs/local-start.md#manage-the-installation)
  to run privately. Keep passwords, verification codes, mail, tokens, cookies,
  credentials, raw logs and environment dumps out of chat.
- Preserve existing data. Avoid volume removal, destructive resets, changes
  to live settings, public tunnels and deployments during a local walkthrough.
- If sign-in stalls, use the [English](docs/local-start.md#if-sign-in-stops)
  or [Russian](docs/local-start-ru.md#если-вход-остановился) troubleshooting guide.
  A healthy stack alone does not confirm the browser round trip.

## For developers

For an integration request, inspect [the demo client](quickstart/rp.py),
identify the app's OpenID Connect library and confirm its callback URL.
Register a separate client for that app. Review the [operator guide](docs/operator-configuration.md)
before moving beyond local development.

For repository changes, see [CONTRIBUTING.md](CONTRIBUTING.md). An optional
[browser check](quickstart/check_login.py) creates a fictional user in a
disposable local installation. Follow the script's setup instructions,
including its Chromium dependency and port overrides. Run it on an isolated
test stack. Keep this automated check separate from the person's own sign-in.
