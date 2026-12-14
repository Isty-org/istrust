"""Check two verified TLS connections to the bundled Caddyfile in isolated Docker."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import time


CADDY = "caddy@sha256:1e40b251ca9639ead7b5cd2cedcc8765adfbabb99450fe23f130eefabf50f4bc"
CLIENT = "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
HOST = "localhost"
HYBRID = "X25519MLKEM768"


def negotiated_group(report: str) -> str | None:
    """Only attribute a group to a verified, completed TLS 1.3 handshake."""
    if not re.search(r"^Verification:\s*OK\s*$", report, re.M):
        return None
    if not re.search(r"^Protocol version:\s*TLSv1\.3\s*$", report, re.M):
        return None
    group = re.search(r"^(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*([^,\s]+)", report, re.M)
    return group[1].upper() if group else None


def docker(*args: str, stdin: bytes = b"", timeout: int = 30) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, timeout=timeout)


def local_root(container: str) -> bytes:
    for _ in range(30):
        public_cert = docker("exec", container, "cat", "/data/caddy/pki/authorities/local/root.crt")
        if public_cert.returncode == 0 and public_cert.stdout.startswith(b"-----BEGIN CERTIFICATE-----"):
            return public_cert.stdout
        time.sleep(0.2)
    raise RuntimeError("Caddy did not issue the temporary local certificate.")


def check_client(container: str, root: bytes, offer: str, expected: str) -> bool:
    result = docker(
        "run", "--pull=never", "--rm", "-i", "--network", "container:" + container, CLIENT,
        "openssl", "s_client", "-connect", "127.0.0.1:443", "-servername", HOST,
        "-verify_hostname", HOST, "-verify_return_error", "-CAfile", "/dev/stdin",
        "-tls1_3", "-brief", "-groups", offer, stdin=root,
    )
    report = (result.stderr + result.stdout).decode("utf-8", "replace")
    group = negotiated_group(report) if not result.returncode else None
    print(json.dumps({"expected": expected, "negotiated": group or "unknown", "verified": group == expected}))
    return group == expected


def main() -> int:
    config = Path(__file__).resolve().with_name("Caddyfile")
    if not config.is_file():
        raise RuntimeError("Run this check next to the exported Caddyfile.")
    for image in (CLIENT, CADDY):
        if docker("image", "inspect", image).returncode and docker("pull", image, timeout=240).returncode:
            raise RuntimeError("Could not fetch the required image " + image)
    server = docker(
        "run", "--pull=never", "--rm", "-d", "--network", "none", "--tmpfs", "/data",
        "--tmpfs", "/config", "-v", f"{config}:/etc/caddy/Caddyfile:ro",
        "-e", f"ISTRUST_DOMAIN={HOST}", CADDY,
    )
    if server.returncode:
        raise RuntimeError("Could not start the disposable Caddy container.")
    container = server.stdout.decode("ascii").strip()
    try:
        root = local_root(container)
        hybrid = check_client(container, root, HYBRID + ":X25519", HYBRID)
        classic = check_client(container, root, "X25519", "X25519")
        return 0 if hybrid and classic else 1
    finally:
        docker("rm", "--force", "--volumes", container).check_returncode()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"HTTPS check incomplete. {error}")
