# Contributing to Istrust

Start with the [local walkthrough](README.md). Reproduce the behavior using
fictional accounts. For sensitive reports use [private reporting](SECURITY.md).
For other changes describe the use case, the affected API and any visible
changes to sign-in, recovery or administrator access.

## Run the checks

Use Python 3.12 on Linux for all checks, including the file permissions of the
local initializer. Start in a clean checkout without a live service environment.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
python -m pip check
python -m ruff check app tests quickstart
python -B -m pytest -q
docker compose up --build --wait
```

Try first sign-in, consent, the return to the demo application, sign-out and
sign-in after restart. Preserve an existing identifier across the restart.
Share the versions tested, commands and outcomes. Omit credentials, message
contents and full request URLs from reports.

Changes to account ownership, tokens or sessions need tests for successful
access, denied access and revocation. Database changes need a new migration
and an upgrade check against existing data. Keep released revisions stable.
Update dependency declarations and their hash-locked files together.
Include provenance and licensing for new assets in the
[third-party notices](THIRD_PARTY_NOTICES.md).
