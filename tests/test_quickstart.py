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

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from fastapi.testclient import TestClient
import jwt
import pytest


ROOT = Path(__file__).resolve().parents[1]


def load_example(name, monkeypatch):
    source = ROOT / "quickstart" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"sample_oidc_{name}", source)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, mod)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def rp(monkeypatch, request):
    monkeypatch.setenv("ISSUER", "http://localhost:8080")
    monkeypatch.setenv("RP_ORIGIN", "http://127.0.0.1:8081")
    monkeypatch.delenv("DEMO_ID_TOKEN_ALG", raising=False)
    if getattr(request, "param", None):
        monkeypatch.setenv("DEMO_ID_TOKEN_ALG", request.param)
    return load_example("rp", monkeypatch)


def csrf(response):
    return re.search(r'name="csrf" value="([^"]+)"', response.text)[1]


@pytest.mark.skipif(os.name != "posix", reason="The initializer always runs in a Linux container.")
def test_parallel_initialization_preserves_per_installation_secrets(tmp_path, monkeypatch):
    import pwd
    local = load_example("local", monkeypatch)
    monkeypatch.setattr(pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=os.getuid()))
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


def test_local_id_key_survives_restarts_and_rollback(tmp_path, monkeypatch):
    monkeypatch.delenv("DEMO_ID_TOKEN_ALG", raising=False)
    monkeypatch.setenv("JWT_USER_MLDSA_PROFILE_FILE", "")
    local = load_example("local", monkeypatch)
    profile = tmp_path / "demo-id" / "profile.json"
    monkeypatch.setattr(local, "ID_PROFILE", profile)

    def initialize(algorithm):
        monkeypatch.setattr(local, "ID_ALGORITHM", algorithm)
        local.use_id_profile(initializing=True)
        assert "JWT_USER_MLDSA_PROFILE_FILE" not in os.environ
        local.prepare_id_signing(profile, algorithm, "http://localhost:8080", "RU")
        local.use_id_profile()

    assert local.ID_ALGORITHM == "RS256"
    initialize("RS256")
    assert not profile.parent.exists() and "JWT_USER_MLDSA_PROFILE_FILE" not in os.environ
    initialize("ML-DSA-44")
    assert os.environ["JWT_USER_MLDSA_PROFILE_FILE"] == str(profile)
    original = json.loads(profile.read_bytes())
    entry, = original["keys"]
    assert entry["purpose"] == "id" and entry["clients"] == ["local-demo"]
    assert original["active"] == {"id": {"local-demo": entry["kid"]}, "access": {}}
    private = serialization.load_pem_private_key((profile.parent / entry["private_key_file"]).read_bytes(), None)
    public = serialization.load_pem_public_key((profile.parent / entry["public_key_file"]).read_bytes())
    assert isinstance(private, MLDSA44PrivateKey) and public == private.public_key()
    if os.name == "posix":
        assert all(file.stat().st_mode & 0o777 == 0o400 for file in profile.parent.iterdir())
    initialize("RS256")
    retained = json.loads(profile.read_bytes())
    assert retained["active"] == {"id": {}, "access": {}}
    assert retained["keys"] == [{k: v for k, v in entry.items() if k != "private_key_file"}]
    assert os.environ["JWT_USER_MLDSA_PROFILE_FILE"] == str(profile)
    initialize("ML-DSA-44")
    assert json.loads(profile.read_bytes()) == original
    (profile.parent / entry["private_key_file"]).unlink()
    with pytest.raises(SystemExit, match="original"):
        initialize("ML-DSA-44")


def sign_fixture(algorithm, claims):
    kid = "example-" + algorithm
    if algorithm == "RS256":
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
        token = jwt.encode(claims, private, algorithm=algorithm, headers={"kid": kid})
    else:
        private = MLDSA44PrivateKey.generate()
        encode = jwt.utils.base64url_encode
        jwk = {"kty": "AKP", "pub": encode(private.public_key().public_bytes_raw()).decode()}
        header = {"alg": algorithm, "kid": kid, "typ": "JWT"}
        message = b".".join(encode(json.dumps(part).encode()) for part in (header, claims))
        token = (message + b"." + encode(private.sign(message))).decode()
    return token, {**jwk, "kid": kid, "alg": algorithm, "use": "sig"}


@pytest.mark.parametrize("rp", [None, "ML-DSA-44"], indirect=True)
def test_one_callback_per_browser_and_logout(rp, monkeypatch):
    active = {}

    def issuer(path, values=None):
        if path.endswith("openid-configuration"):
            return {"issuer": rp.ISSUER, "authorization_endpoint": rp.ISSUER + "/oauth/authorize",
                    "token_endpoint": rp.ISSUER + "/oauth/token", "jwks_uri": rp.ISSUER + "/.well-known/jwks.json",
                    "id_token_signing_alg_values_supported": ["RS256", "ML-DSA-44"]}
        if path == "/.well-known/jwks.json":
            return {"keys": active["keys"]}
        assert path == "/oauth/token" and values["code_verifier"] == active["verifier"]
        claim = {"iss": rp.ISSUER, "aud": rp.CLIENT, "iat": int(time.time()), "exp": int(time.time()) + 300,
                 "sub": "example-user", "typ": "id", "email_verified": True, "email": "fixture@example.org",
                 "nonce": active["nonce"]}
        tokens, keys = zip(*(sign_fixture(alg, claim) for alg in ("RS256", "ML-DSA-44")))
        active["keys"] = list(keys)
        return {"id_token": tokens[0 if rp.ID_ALGORITHM == "RS256" else 1]}

    monkeypatch.setattr(rp, "issuer_json", issuer)
    with TestClient(rp.app, base_url=rp.ORIGIN) as first, TestClient(rp.app, base_url=rp.ORIGIN) as second:
        assert first.get("/health").json() == {"status": "ok", "id_token_algorithm": rp.ID_ALGORITHM}
        start = first.post("/login", data={"csrf": csrf(first.get("/"))}, follow_redirects=False)
        params = parse_qs(urlsplit(start.headers["location"]).query)
        assert "alg" not in params and "id_token_signed_response_alg" not in params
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


@pytest.mark.parametrize("rp", [None, "ML-DSA-44"], indirect=True)
@pytest.mark.parametrize("change", ["iss", "aud", "nonce", "exp", "signature", "typ", "email_verified", "algorithm"])
def test_callback_validates_issuer_audience_time_nonce_and_signature(rp, monkeypatch, change):
    now = int(time.time())
    claims = {"iss": rp.ISSUER, "aud": rp.CLIENT, "nonce": "expected", "iat": now, "exp": now + 30,
              "typ": "id", "sub": "fixture", "email": "fixture@example.org", "email_verified": True}
    if change in claims:
        claims[change] = now - 20 if change == "exp" else "other"
    algorithm = rp.ID_ALGORITHM
    if change == "algorithm":
        algorithm = "RS256" if algorithm == "ML-DSA-44" else "ML-DSA-44"
    token, jwk = sign_fixture(algorithm, claims)
    if change == "signature":
        _, jwk = sign_fixture(algorithm, claims)
    monkeypatch.setattr(rp, "issuer_json", lambda path: {"keys": [jwk]})
    with pytest.raises((ValueError, jwt.PyJWTError)):
        rp.verify(token, "expected")


@pytest.mark.parametrize("rp", ["ML-DSA-44"], indirect=True)
def test_opt_in_rejects_incomplete_discovery_and_invalid_keys(rp, monkeypatch):
    discovery = {"issuer": rp.ISSUER, "authorization_endpoint": rp.ISSUER + "/oauth/authorize",
                 "token_endpoint": rp.ISSUER + "/oauth/token", "jwks_uri": rp.ISSUER + "/.well-known/jwks.json",
                 "id_token_signing_alg_values_supported": ["RS256"]}
    monkeypatch.setattr(rp, "issuer_json", lambda path: discovery)
    with TestClient(rp.app, base_url=rp.ORIGIN) as browser:
        assert browser.post("/login", data={"csrf": csrf(browser.get("/"))}).status_code == 503
    now = int(time.time())
    claims = {"iss": rp.ISSUER, "aud": rp.CLIENT, "nonce": "expected", "iat": now, "exp": now + 60,
              "typ": "id", "sub": "fixture", "email": "fixture@example.org", "email_verified": True}
    token, key = sign_fixture("ML-DSA-44", claims)
    monkeypatch.setattr(rp, "issuer_json", lambda path: {"keys": [key]})
    with pytest.raises(jwt.InvalidSignatureError):
        rp.verify(token.rsplit(".", 1)[0] + ".AA", "expected")
    for keys in ([], [key, key], [key, dict(key, alg="RS256")], [dict(key, kty="RSA")],
                 [dict(key, priv="unused")], [dict(key, alg="RS256")], [dict(key, use="enc")],
                 [dict(key, pub="AA")], [dict(key, pub=key["pub"] + "=")]):
        monkeypatch.setattr(rp, "issuer_json", lambda path: {"keys": keys})
        with pytest.raises((ValueError, jwt.PyJWTError)):
            rp.verify(token, "expected")


def test_demo_rejects_an_unknown_algorithm_at_startup(monkeypatch):
    monkeypatch.setenv("ISSUER", "http://localhost:8080")
    monkeypatch.setenv("RP_ORIGIN", "http://127.0.0.1:8081")
    monkeypatch.setenv("DEMO_ID_TOKEN_ALG", "auto")
    with pytest.raises(RuntimeError, match="RS256"):
        load_example("rp", monkeypatch)
    with pytest.raises(SystemExit, match="RS256"):
        load_example("local", monkeypatch)
