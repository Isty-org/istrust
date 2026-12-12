"""Verify regional encrypted fields or rewrap them in committed batches."""

import argparse
import json


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--dry-run", action="store_true", help="Read-only inventory (default).")
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--max-batches", type=int)
    args = parser.parse_args()
    try:
        from app.db import SessionLocal
        from app.services.ciphertext_rotation import run
        report = run(SessionLocal, apply=args.apply, batch_size=args.batch_size, max_batches=args.max_batches)
    except Exception:
        # SQL exceptions may carry bound parameters. Only counters leave this CLI.
        print(json.dumps({"errors": 1}))
        return 1
    print(json.dumps(report, sort_keys=True))
    if any(counts["unavailable"] or counts["invalid"] for counts in report.values()):
        return 1
    return 2 if args.apply and any(c["previous"] or c["legacy"] for c in report.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
