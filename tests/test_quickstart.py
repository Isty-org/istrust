"""Contract of the public example application, including independent browsers."""
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import parse_qs, urlsplit
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import jwt
import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def rp(monkeypatch):

    monkeypatch.setenv("ISSUER", "http://localhost:8080")
    monkeypatch.setenv("RP_ORIGIN", "http://127.0.0.1:8081")
    source = ROOT / "quickstart/rp.py"
    spec = importlib.util.spec_from_file_location("sample_oidc_rp", source)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, mod)
    spec.loader.exec_module(mod)
    return mod


def csrf(response):
    return re.search(r'name="csrf" value="([^"]+)"', response.text)[1]


@pytest.mark.skipif(os.name != "posix", reason="The initializer always runs in a Linux container.")
def test_parallel_initialization_preserves_per_installation_secrets(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("local_quickstart", ROOT / "quickstart/local.py")
    local = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(local)
    monkeypatch.setattr(local.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(local.os, "fchown", lambda *_: None)
    keys = []
    for install in ("first", "second"):
        folder = tmp_path / install
        folder.mkdir()
        monkeypatch.setattr(local, "CONFIG", folder)
        monkeypatch.setattr(local, "DOCUMENT", folder / "runtime.json")
        monkeypatch.setattr(local, "PG_PASSWORD", folder / "password")
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _: local.prepare(), range(2)))
        original = json.loads(local.DOCUMENT.read_bytes())
        assert original["DB_PASSWORD"] == local.PG_PASSWORD.read_text()
        assert local.DOCUMENT.stat().st_mode & 0o777 == 0o400
        local.prepare()
        assert json.loads(local.DOCUMENT.read_bytes()) == original
        keys.append(original)
    assert all(keys[0][name] != keys[1][name] for name in keys[0])


def test_one_callback_per_browser_and_logout(rp, monkeypatch):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key())),
                  "kid": "example", "alg": "RS256", "use": "sig"}
    active = {}

    def issuer(path, values=None):
        if path.endswith("openid-configuration"):
            return {"issuer": rp.ISSUER, "authorization_endpoint": rp.ISSUER + "/oauth/authorize",
                    "token_endpoint": rp.ISSUER + "/oauth/token", "jwks_uri": rp.ISSUER + "/.well-known/jwks.json"}
        if path.endswith("jwks.json"):
            return {"keys": [public_jwk]}
        assert path == "/oauth/token" and values["code_verifier"] == active["verifier"]
        claim = {"iss": rp.ISSUER, "aud": rp.CLIENT, "iat": int(time.time()), "exp": int(time.time()) + 300,
                 "sub": "example-user", "typ": "id", "email_verified": True, "email": "fixture@example.org",
                 "nonce": active["nonce"]}
        return {"id_token": jwt.encode(claim, private, algorithm="RS256", headers={"kid": "example"})}

    monkeypatch.setattr(rp, "issuer_json", issuer)
    with TestClient(rp.app, base_url=rp.ORIGIN) as first, TestClient(rp.app, base_url=rp.ORIGIN) as second:
        start = first.post("/login", data={"csrf": csrf(first.get("/"))}, follow_redirects=False)
        params = parse_qs(urlsplit(start.headers["location"]).query)
        flow = rp.flows[params["state"][0]]
        assert params["code_challenge_method"] == ["S256"] and params["nonce"] == [flow.nonce]
        assert params["code_challenge"] == [rp.base64.urlsafe_b64encode(rp.hashlib.sha256(
            flow.verifier.encode()).digest()).rstrip(b"=").decode()]
        active.update(verifier=flow.verifier, nonce=flow.nonce)
        callback = {"state": params["state"][0], "code": "local-code"}
        second.get("/")
        assert second.get("/callback", params=callback).status_code == 400
        assert first.get("/callback", params=callback, follow_redirects=False).status_code == 303
        assert first.get("/callback", params=callback).status_code == 400
        signed = first.get("/")
        assert "fixture@example.org" in signed.text and "fixture@example.org" not in second.get("/").text
        cookie = first.cookies[rp.COOKIE]
        assert first.post("/logout", data={"csrf": csrf(signed)}, follow_redirects=False).headers["location"] == rp.ISSUER + "/ui/logout"
        assert "Signed in" not in first.get("/", headers={"Cookie": f"{rp.COOKIE}={cookie}"}).text


@pytest.mark.parametrize("change", ["iss", "aud", "nonce", "exp", "signature"])
def test_callback_validates_issuer_audience_time_nonce_and_signature(rp, monkeypatch, change):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key())), "kid": "example",
           "alg": "RS256", "use": "sig"}
    monkeypatch.setattr(rp, "issuer_json", lambda path: {"keys": [jwk]})
    now = int(time.time())
    claims = {"iss": rp.ISSUER, "aud": rp.CLIENT, "nonce": "expected", "iat": now, "exp": now + 30,
              "typ": "id", "sub": "fixture", "email": "fixture@example.org", "email_verified": True}
    if change == "signature":
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        claims[change] = now - 20 if change == "exp" else "other"
    token = jwt.encode(claims, private, algorithm="RS256", headers={"kid": "example"})
    with pytest.raises((ValueError, jwt.PyJWTError)):
        rp.verify(token, "expected")
