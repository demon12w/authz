"""GitHub OAuth 2.0 — client side (no OIDC).

GitHub doesn't issue ID tokens. The flow is plain OAuth 2.0, then a
``GET /user`` call to fetch profile. Security-wise the access token's
provenance (from GitHub's TLS-protected token endpoint) is what we trust for
identity — there's no signed identity claim.

If you're designing a new provider: do OIDC. GitHub works here because it's
GitHub — users know the brand, and a bearer token over TLS is acceptable when
the issuer is trustworthy.
"""

from urllib.parse import urlencode

import httpx
from fastapi import HTTPException, status

from app.config import settings

GH_AUTHZ = "https://github.com/login/oauth/authorize"
GH_TOKEN = "https://github.com/login/oauth/access_token"
GH_USER = "https://api.github.com/user"
GH_EMAIL = "https://api.github.com/user/emails"


def build_authz_url(redirect_uri: str, state: str) -> str:
    params = {
        "client_id": settings.github_client_id,
        "redirect_uri": redirect_uri,
        "scope": "read:user user:email",
        "state": state,
    }
    return f"{GH_AUTHZ}?{urlencode(params)}"


async def exchange_code(code: str, redirect_uri: str) -> dict:
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(
            GH_TOKEN,
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
                "redirect_uri": redirect_uri,
            },
        )
    if r.status_code != 200:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, f"github token exchange failed: {r.text}"
        )
    body = r.json()
    if "access_token" not in body:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"github error: {body}")
    return body


async def fetch_profile(access_token: str) -> dict:
    h = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
    }
    async with httpx.AsyncClient(timeout=10) as c:
        user = (await c.get(GH_USER, headers=h)).json()
        if not user.get("email"):
            emails = (await c.get(GH_EMAIL, headers=h)).json()
            primary = next(
                (e["email"] for e in emails if e.get("primary") and e.get("verified")),
                None,
            )
            user["email"] = primary
    return user
