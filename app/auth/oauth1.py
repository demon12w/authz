"""OAuth 1.0a signature verification (RFC 5849) — provider side.

OAuth 1.0a signs every request with HMAC-SHA1 over a normalized base string:

::

    base_string = METHOD & pct(url) & pct(normalized_params)
    signing_key = pct(consumer_secret) & pct(token_secret)
    signature   = base64(HMAC-SHA1(signing_key, base_string))

Replay is mitigated via ``oauth_nonce`` + ``oauth_timestamp`` (±10 minutes).

We hand-roll the base-string construction rather than pull in authlib's Flask
integration, because the math is small and the learning is in seeing the
normalization rules (sort by key then by value, percent-encode with a specific
unreserved set, etc.).
"""

import base64
import hashlib
import hmac
import time
from urllib.parse import quote, urlparse

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.core.nonce_store import check_and_store_nonce
from app.db.session import get_db
from app.models.oauth1_client import OAuth1Client
from app.models.oauth1_token import OAuth1AccessToken
from app.models.user import User

SIG_METHOD = "HMAC-SHA1"
MAX_SKEW_SECONDS = 600  # RFC recommends ~10 minutes


def _pct(s: str) -> str:
    # RFC 5849 §3.6 unreserved set.
    return quote(s, safe="-._~")


def _parse_auth_header(h: str) -> dict[str, str]:
    # Accept "OAuth k=\"v\", k=\"v\", ..." — the canonical form.
    body = h[6:] if h[:6].lower() == "oauth " else h
    out: dict[str, str] = {}
    for part in body.split(","):
        if "=" not in part:
            continue
        k, v = part.strip().split("=", 1)
        out[k.strip()] = v.strip().strip('"')
    return out


def _normalize_params(items: list[tuple[str, str]]) -> str:
    encoded = sorted((_pct(k), _pct(v)) for k, v in items)
    return "&".join(f"{k}={v}" for k, v in encoded)


def _base_string(method: str, url: str, params: list[tuple[str, str]]) -> str:
    parsed = urlparse(url)
    # Canonical URL: scheme://host[:non-default-port]/path, no query, no fragment.
    host = parsed.hostname or ""
    scheme = parsed.scheme.lower()
    port = parsed.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    canonical_url = f"{scheme}://{host}{parsed.path}"
    return "&".join([method.upper(), _pct(canonical_url), _pct(_normalize_params(params))])


def _compute_sig(base_string: str, consumer_secret: str, token_secret: str = "") -> str:
    signing_key = f"{_pct(consumer_secret)}&{_pct(token_secret)}".encode()
    mac = hmac.new(signing_key, base_string.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(mac).decode()


async def _verify_signature(
    request: Request,
    db: AsyncSession,
    *,
    consumer_secret: str,
    token_secret: str = "",
    extra_params: list[tuple[str, str]] | None = None,
) -> dict[str, str]:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("oauth "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "oauth1 required")

    auth_params = _parse_auth_header(header)
    required = {"oauth_consumer_key", "oauth_nonce", "oauth_timestamp", "oauth_signature", "oauth_signature_method"}
    if not required.issubset(auth_params):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "missing oauth1 fields")
    if auth_params["oauth_signature_method"] != SIG_METHOD:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unsupported sig method")

    try:
        ts = int(auth_params["oauth_timestamp"])
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad timestamp")
    if abs(int(time.time()) - ts) > MAX_SKEW_SECONDS:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "oauth1 timestamp skew")

    fresh = await check_and_store_nonce(
        db,
        "oauth1",
        f"{auth_params['oauth_consumer_key']}:{auth_params['oauth_nonce']}",
        ttl_seconds=MAX_SKEW_SECONDS,
    )
    if not fresh:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "oauth1 replay")

    # Assemble the param list: oauth_* from header (minus signature) + query + form.
    params: list[tuple[str, str]] = [
        (k, v) for k, v in auth_params.items() if k != "oauth_signature"
    ]
    for k, v in request.query_params.multi_items():
        params.append((k, v))
    if request.method.upper() in ("POST", "PUT", "PATCH"):
        ctype = request.headers.get("content-type", "")
        if ctype.startswith("application/x-www-form-urlencoded"):
            form = await request.form()
            for k, v in form.multi_items():
                params.append((k, str(v)))
    if extra_params:
        params.extend(extra_params)

    base_string = _base_string(request.method, str(request.url), params)
    expected = _compute_sig(base_string, consumer_secret, token_secret)
    if not safe_eq(expected, auth_params["oauth_signature"]):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad oauth1 signature")

    return auth_params


async def require_oauth1_consumer(
    request: Request, db: AsyncSession = Depends(get_db)
) -> OAuth1Client:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("oauth "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "oauth1 required")
    ck = _parse_auth_header(header).get("oauth_consumer_key", "")
    client = await db.scalar(select(OAuth1Client).where(OAuth1Client.client_key == ck))
    if not client:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown consumer")
    await _verify_signature(request, db, consumer_secret=client.client_secret)
    return client


async def require_oauth1_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("oauth "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "oauth1 required")
    auth = _parse_auth_header(header)
    ck = auth.get("oauth_consumer_key", "")
    token = auth.get("oauth_token", "")
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "oauth_token required")

    client = await db.scalar(select(OAuth1Client).where(OAuth1Client.client_key == ck))
    if not client:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown consumer")
    access = await db.scalar(select(OAuth1AccessToken).where(OAuth1AccessToken.token == token))
    if not access or access.client_key != client.client_key:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid access token")

    await _verify_signature(
        request,
        db,
        consumer_secret=client.client_secret,
        token_secret=access.token_secret,
    )
    user = await db.get(User, access.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
