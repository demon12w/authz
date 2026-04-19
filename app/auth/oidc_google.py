"""Google OpenID Connect — client side.

OIDC = OAuth 2.0 + an ``id_token`` (signed JWT) that authenticates the user.
Google publishes keys at ``https://www.googleapis.com/oauth2/v3/certs``. We:

1. Send the user to Google's authorize endpoint with ``state`` and ``nonce``
   (and PKCE).
2. Exchange the returned code for tokens.
3. Verify the ``id_token`` signature with the JWKS key matching ``kid``, and
   check ``iss``, ``aud``, ``exp``, and our ``nonce``.

``state`` blocks CSRF. ``nonce`` blocks ID-token replay.
"""

import base64
import hashlib
import json
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, status
from jwt.algorithms import RSAAlgorithm

from app.config import settings

GOOGLE_AUTHZ = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISS = "https://accounts.google.com"


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def build_authz_url(
    redirect_uri: str, state: str, nonce: str, code_challenge: str
) -> str:
    params = {
        "response_type": "code",
        "client_id": settings.google_client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "access_type": "offline",  # request a refresh token
        "prompt": "consent",
    }
    return f"{GOOGLE_AUTHZ}?{urlencode(params)}"


async def exchange_code(code: str, redirect_uri: str, code_verifier: str) -> dict:
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(
            GOOGLE_TOKEN,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
        )
    if r.status_code != 200:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, f"google token exchange failed: {r.text}"
        )
    return r.json()


async def verify_id_token(id_token: str, expected_nonce: str) -> dict:
    async with httpx.AsyncClient(timeout=10) as c:
        jwks = (await c.get(GOOGLE_JWKS)).json()
    header = jwt.get_unverified_header(id_token)
    kid = header.get("kid")
    jwk = next((k for k in jwks["keys"] if k["kid"] == kid), None)
    if not jwk:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown google kid")
    public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
    claims = jwt.decode(
        id_token,
        public_key,
        algorithms=["RS256"],
        audience=settings.google_client_id,
        issuer=GOOGLE_ISS,
    )
    if claims.get("nonce") != expected_nonce:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "nonce mismatch")
    return claims
