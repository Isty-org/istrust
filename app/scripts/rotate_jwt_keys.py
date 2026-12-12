"""Manage the issuer's local manifest. Commands never print key material."""

import argparse
import json
from pathlib import Path
import sys
from cryptography.exceptions import UnsupportedAlgorithm

from app.services.jwt_rotation import MAX_JWT_SECONDS, RotationError, change


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage a local RS256 issuer key set")
    parser.add_argument("--manifest", required=True, type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("init", "publish", "activate", "retire", "revoke"):
        sub = actions.add_parser(action)
        sub.add_argument("kid")
        if action in {"init", "publish", "activate", "revoke"}:
            sub.add_argument("--private-file", dest="private", required=action in {"init", "activate"})
        if action in {"init", "publish"}:
            sub.add_argument("--public-file", dest="public")
        if action == "init":
            sub.add_argument("--cache-seconds", required=True, type=int, help="Longest confirmed external JWKS cache time")
            sub.add_argument("--grace-seconds", type=int, default=300, help="Clock skew and in-flight signing margin")
            sub.add_argument("--max-token-seconds", type=int, default=MAX_JWT_SECONDS,
                             help="Longest possible signed token lifetime, including imported credentials")
        if action == "revoke":
            sub.add_argument("--replacement", help="Published replacement when the active signing key is withdrawn")
    args = vars(parser.parse_args(argv))
    try:
        result = change(args.pop("manifest"), **args)
    except RotationError as err:
        print(str(err), file=sys.stderr)
        return 2
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, UnsupportedAlgorithm):
        print("Invalid manifest, key material or operator settings. No key values are displayed.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
