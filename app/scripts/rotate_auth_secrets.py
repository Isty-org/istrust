"""Manage one region's local symmetric key manifest without printing secrets."""

import argparse
from pathlib import Path
import json
import sys

from app.config import Settings
from app.services.secret_rotation import SecretRotationError, change
from app.services.secret_versions import PURPOSES


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--region", required=True, choices=("RU", "INT"))
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("init", "status", "prepare", "activate", "seal", "retire", "revoke"):
        cmd = actions.add_parser(name)
        if name not in ("init", "status"):
            cmd.add_argument("purpose", choices=sorted(PURPOSES - {"index"}))
            cmd.add_argument("kid")
        if name in ("activate", "seal", "revoke"):
            cmd.add_argument("--read-set", required=True, help="Reader set verified in every deployed process")
        if name in ("seal", "retire", "revoke"):
            cmd.add_argument("--drained", required=True, action="store_true", help="All prior writers have drained")
        if name == "revoke":
            cmd.add_argument("--accept-loss", required=True, action="store_true")
            cmd.add_argument("--replacement")
    args = vars(parser.parse_args(argv))
    try:
        cfg = Settings()
        if args.pop("region") != cfg.account_region:
            raise SecretRotationError("Selected region differs from service configuration")
        path = args.pop("manifest")
        if args["action"] == "retire":
            if not cfg.auth_secret_ring_file:
                raise SecretRotationError("Retirement requires the same configured manifest as the service")
            from app.db import SessionLocal
            with SessionLocal() as db:
                result = change(path, cfg, db=db, **args)
        else:
            result = change(path, cfg, **args)
    except SecretRotationError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception:
        # Filesystem, configuration and database errors can include sensitive inputs.
        print("Could not verify regional key configuration or storage. No key values are displayed.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
