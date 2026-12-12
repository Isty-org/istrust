"""Check the issuer contract against an isolated local database without operator credentials."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

from app.operator_trust import origin, TrustConfigurationError


@pytest.mark.parametrize("value", ["http://auth.example.org", "https://user@auth.example.org",
                                  "https://auth.example.org/path", "https://auth.example.org?test=1"])
def test_production_origin_rejects_ambiguous_or_insecure_values(value):
    with pytest.raises(TrustConfigurationError):
        origin(value)


def test_service_advertises_the_configured_issuer_and_serves_only_public_key_material(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {key: os.environ[key] for key in ("PATH", "LD_LIBRARY_PATH", "HOME", "SystemRoot", "TEMP", "TMP", "USERPROFILE")
           if key in os.environ}
    env.update(ENVIRONMENT="development", AUTH_OPERATOR_PROFILE="core", PUBLIC_BASE_URL="http://localhost:8080",
               JWT_PRIVATE_KEY_FILE=str(tmp_path / "test-only.pem"),
               DATABASE_URL="sqlite:///" + (tmp_path / "fixture.sqlite").as_posix())
    program = """
import sys
sys.path.insert(0, ".")
from fastapi.testclient import TestClient
from app.main import app
with TestClient(app, base_url="http://localhost:8080") as client:
    assert client.get("/health").json()["status"] == "ok"
    discovery = client.get("/.well-known/openid-configuration").json()
    assert discovery["issuer"] == "http://localhost:8080"
    assert discovery["jwks_uri"] == discovery["issuer"] + "/.well-known/jwks.json"
    keys = client.get(discovery["jwks_uri"]).json()["keys"]
    assert keys and all(k["kty"] == "RSA" and k["alg"] == "RS256" and k["kid"] for k in keys)
    assert all({"d", "p", "q", "dp", "dq", "qi", "oth", "k"}.isdisjoint(k) for k in keys)
    assert client.get("/ui/login").status_code == 200
"""
    result = subprocess.run([sys.executable, "-IB", "-c", program], cwd=root, env=env,
                            capture_output=True, timeout=120)
    assert result.returncode == 0, "Isolated startup, discovery or public key check failed"
