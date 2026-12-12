"""Measure synthetic Argon2 verification latency and process memory on Linux."""

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import json
import math
from statistics import median
import sys
from threading import Barrier
from time import perf_counter

from argon2 import PasswordHasher, extract_parameters

from app.services.password_hashing import hash_user_password, verify_user_password


def main() -> None:
    if sys.platform != "linux":
        raise SystemExit("Run this benchmark on Linux to measure peak RSS in KiB.")
    import resource  # Linux target image, ru_maxrss in KiB
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--per-worker", type=int, default=8)
    parser.add_argument("--profile", choices=("baseline", "current"), default="current")
    args = parser.parse_args()
    if args.workers < 1 or args.per_worker < 1:
        parser.error("workers and per-worker must be positive")
    password = "Synthetic benchmark input"
    verify: Callable[[], bool]
    if args.profile == "baseline":
        # Previous service profile and successful verification path for an unmarked PHC.
        baseline = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, salt_len=16, hash_len=32)
        encoded = baseline.hash(password)
        verify = partial(baseline.verify, encoded, password)
    else:
        encoded = hash_user_password(password)
        verify = partial(verify_user_password, password, encoded)
    params = extract_parameters(encoded.removeprefix("nfc-v1:"))
    ready = Barrier(args.workers + 1)

    def verify_batch() -> list[float]:
        ready.wait()
        samples = []
        for _ in range(args.per_worker):
            start = perf_counter()
            if not verify():
                raise RuntimeError("Synthetic verification failed")
            samples.append(1000 * (perf_counter() - start))
        return samples

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        batches = [pool.submit(verify_batch) for _ in range(args.workers)]
        start = perf_counter()
        ready.wait()
        times = sorted(t for batch in batches for t in batch.result())
        duration = perf_counter() - start
    print(json.dumps({
        "profile": args.profile, "workers": args.workers, "verifications": len(times), "memory_kib": params.memory_cost,
        "time_cost": params.time_cost, "lanes": params.parallelism, "per_second": round(len(times) / duration, 2),
        "p50_ms": round(median(times), 1), "p95_ms": round(times[math.ceil(len(times) * .95) - 1], 1),
        "process_peak_rss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
    }))


if __name__ == "__main__":
    main()
