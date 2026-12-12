"""One-process, loopback-only OIDC relying party for the local walkthrough."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from html import escape
from http.client import HTTPConnection, HTTPException as TransportError
import json
import os
import secrets
from threading import Lock
import time
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
import jwt
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

CLIENT = "local-demo"
ISSUER = os.environ["ISSUER"]
ORIGIN = os.environ["RP_ORIGIN"]
CALLBACK = ORIGIN + "/callback"
COOKIE = "istrust_demo_session"


def check_local_origin(value: str, host: str) -> None:
    address = urlsplit(value)
    if address.scheme != "http" or address.hostname != host or not address.port or value != f"http://{host}:{address.port}":
        raise RuntimeError("Use the configured loopback addresses for this local example.")


check_local_origin(ISSUER, "localhost")
check_local_origin(ORIGIN, "127.0.0.1")
app = FastAPI(docs_url=None, openapi_url=None, redoc_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])


@dataclass(frozen=True)
class Flow:
    browser: str
    nonce: str
    verifier: str
    until: float


@dataclass(frozen=True)
class Browser:
    subject: str
    email: str
    csrf: str
    until: float


flows: dict[str, Flow] = {}
browsers: dict[str, Browser] = {}
lock = Lock()


def sweep(records: dict) -> None:
    now = time.monotonic()
    for key in [key for key, record in records.items() if record.until <= now]:
        del records[key]
    if len(records) >= 1024:
        del records[next(iter(records))]


def issuer_json(path: str, values: dict[str, str] | None = None) -> dict:
    # Compose DNS selects the issuer container. Its public identity stays fixed.
    connection = HTTPConnection("auth", 8080, timeout=5)
    try:
        headers = {"Host": urlsplit(ISSUER).netloc, "Accept": "application/json"}
        if values is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request("POST" if values is not None else "GET", path,
                           urlencode(values) if values is not None else None, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("Issuer request rejected")
        data = response.read(131073)
        if len(data) > 131072:
            raise ValueError("Issuer response too large")
        body = json.loads(data)
        if not isinstance(body, dict):
            raise ValueError("Invalid issuer response")
        return body
    finally:
        connection.close()


def verify(token: str, nonce: str) -> tuple[str, str]:
    head = jwt.get_unverified_header(token)
    if head.get("alg") != "RS256" or not isinstance(head.get("kid"), str) or not head["kid"]:
        raise ValueError("Unexpected signing key")
    keys = [key for key in issuer_json("/.well-known/jwks.json")["keys"]
            if key.get("kid") == head["kid"] and key.get("kty") == "RSA" and key.get("alg") == "RS256"
            and key.get("use") == "sig"]
    if len(keys) != 1:
        raise ValueError("Unknown signing key")
    claims = jwt.decode(token, jwt.PyJWK.from_dict(keys[0], algorithm="RS256").key, algorithms=["RS256"],
                        issuer=ISSUER, audience=CLIENT,
                        options={"strict_aud": True, "require": ["exp", "iat", "sub", "iss", "aud", "nonce"]})
    if (claims.get("typ") != "id" or not isinstance(claims["nonce"], str)
            or not secrets.compare_digest(nonce, claims["nonce"]) or not isinstance(claims["sub"], str)
            or not claims["sub"] or claims.get("email_verified") is not True or not isinstance(claims.get("email"), str)):
        raise ValueError("Identity was not confirmed")
    return claims["sub"], claims["email"]


def page(content: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
                        'content="width=device-width,initial-scale=1"><title>Istrust demo</title><main>'
                        + content + "</main></html>", status)


@app.middleware("http")
async def private_response(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({"Cache-Control": "no-store", "Referrer-Policy": "strict-origin",
                             "Content-Security-Policy": f"default-src 'none'; form-action 'self' {ISSUER}; frame-ancestors 'none'; base-uri 'none'"})
    return response


def set_browser(response, key: str):
    response.set_cookie(COOKIE, key, max_age=3600, httponly=True, samesite="lax", path="/")
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def home(request: Request):
    key = request.cookies.get(COOKIE, "")
    with lock:
        browser = browsers.get(key)
        if browser is None or browser.until <= time.monotonic():
            sweep(browsers)
            key = secrets.token_urlsafe(32)
            browser = Browser("", "", secrets.token_urlsafe(24), time.monotonic() + 3600)
            browsers[key] = browser
    if browser.subject:
        return page("<h1>Signed in</h1><p>Verified email: " + escape(browser.email) + "</p><p>Subject: "
                    + escape(browser.subject) + "</p>" + form("logout", "Sign out", browser.csrf))
    return set_browser(page('<h1>Local demo application</h1>' + form("login", "Sign in with Istrust", browser.csrf)), key)


def form(action: str, label: str, csrf: str) -> str:
    return f'<form method="post" action="/{action}"><input type="hidden" name="csrf" value="{csrf}"><button>{label}</button></form>'


async def browser_form(request: Request) -> str | None:
    key = request.cookies.get(COOKIE, "")
    form_data = await request.form()
    csrf = form_data.get("csrf")
    with lock:
        active = browsers.get(key)
        if (request.headers.get("origin", ORIGIN) == ORIGIN and active and active.until > time.monotonic()
                and isinstance(csrf, str) and csrf.isascii() and secrets.compare_digest(active.csrf, csrf)):
            return key
    return None


@app.post("/login")
async def login(request: Request):
    browser = await browser_form(request)
    if browser is None:
        return page('<p>Open the <a href="/">demo home page</a> and try again.</p>', 403)
    try:
        discovery = await run_in_threadpool(issuer_json, "/.well-known/openid-configuration")
        expected = {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/oauth/authorize",
                    "token_endpoint": ISSUER + "/oauth/token", "jwks_uri": ISSUER + "/.well-known/jwks.json"}
        if any(discovery.get(k) != v for k, v in expected.items()):
            raise ValueError("Unexpected issuer metadata")
    except (OSError, TransportError, ValueError):
        return page("<p>Issuer discovery is unavailable. Check the auth service.</p>", 503)
    state = secrets.token_urlsafe(32)
    flow = Flow(browser, secrets.token_urlsafe(32), secrets.token_urlsafe(48), time.monotonic() + 600)
    with lock:
        sweep(flows)
        flows[state] = flow
    challenge = base64.urlsafe_b64encode(hashlib.sha256(flow.verifier.encode()).digest()).rstrip(b"=").decode()
    params = {"client_id": CLIENT, "response_type": "code", "scope": "openid email", "redirect_uri": CALLBACK,
              "nonce": flow.nonce, "state": state, "code_challenge_method": "S256", "code_challenge": challenge}
    return RedirectResponse(ISSUER + "/oauth/authorize?" + urlencode(params), 303)


@app.get("/callback")
def callback(request: Request):
    params = request.query_params
    state = params.get("state", "")
    key = request.cookies.get(COOKIE, "")
    refused = page('<h1>Sign-in did not complete</h1><p><a href="/">Return to the demo</a></p>', 400)
    with lock:
        flow = flows.get(state)
        browser = browsers.get(key)
        if (not flow or not browser or len(params.getlist("state")) != 1 or flow.browser != key
                or flow.until <= time.monotonic() or browser.until <= time.monotonic()):
            return refused
        del flows[state]
    if "error" in params or len(params.getlist("code")) != 1 or not params["code"]:
        return refused
    try:
        result = issuer_json("/oauth/token", {"grant_type": "authorization_code", "client_id": CLIENT, "code": params["code"],
                            "redirect_uri": CALLBACK, "code_verifier": flow.verifier})
        subject, email = verify(result["id_token"], flow.nonce)
    except (jwt.PyJWTError, KeyError, TypeError, ValueError, OSError, TransportError):
        return refused
    new_key = secrets.token_urlsafe(32)
    with lock:
        if browsers.pop(key, None) != browser:
            return refused
        sweep(browsers)
        browsers[new_key] = Browser(subject, email, secrets.token_urlsafe(24), time.monotonic() + 3600)
    return set_browser(RedirectResponse("/", 303), new_key)


@app.post("/logout")
async def logout(request: Request):
    key = await browser_form(request)
    if key is None:
        return page('<p>Open the <a href="/">demo home page</a> and try again.</p>', 403)
    with lock:
        browsers.pop(key, None)
    response = RedirectResponse(ISSUER + "/ui/logout", 303)
    response.delete_cookie(COOKIE, httponly=True, samesite="lax", path="/")
    return response
