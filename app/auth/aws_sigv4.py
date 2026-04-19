"""AWS Signature V4 verifier.

Same family as Hawk (HMAC over a canonical request), but with AWS's specific
quirks:

* Derived signing key: ``kSecret → kDate → kRegion → kService → kSigning``.
  Blast radius of a leaked derived key is bounded to one day / region / service.
* Timestamp (``x-amz-date``) with a 5-minute skew window replaces a nonce
  store — edge locations can't synchronize nonces cheaply.
* The payload is hashed and included in the canonical request, so a proxy
  can't tamper with the body without breaking the signature.

We verify for a mock service ``narrate`` in region ``us-east-1``. Clients can
sign with ``botocore.auth.SigV4Auth`` pointed at the same service/region.
Spec: https://docs.aws.amazon.com/general/latest/gr/sigv4_signing.html
"""

import hashlib
import hmac
from datetime import UTC, datetime
from urllib.parse import quote

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hmac_utils import safe_eq
from app.db.session import get_db
from app.models.aws_credential import AwsCredential
from app.models.user import User

SERVICE = "narrate"
REGION = "us-east-1"
ALGORITHM = "AWS4-HMAC-SHA256"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret: str, date: str, region: str, service: str) -> bytes:
    k_date = _hmac(("AWS4" + secret).encode("utf-8"), date)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    return _hmac(k_service, "aws4_request")


def _canonical_query(raw_qs: str) -> str:
    if not raw_qs:
        return ""
    pairs: list[tuple[str, str]] = []
    for part in raw_qs.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        pairs.append((quote(k, safe="-_.~"), quote(v, safe="-_.~")))
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)


def _canonical_request(
    method: str,
    uri: str,
    query: str,
    headers: dict[str, str],
    signed_headers: list[str],
    payload: bytes,
) -> str:
    ch_lines = [f"{name}:{headers.get(name, '').strip()}" for name in signed_headers]
    canonical_headers = "\n".join(ch_lines) + "\n"
    return "\n".join(
        [
            method.upper(),
            uri if uri else "/",
            query,
            canonical_headers,
            ";".join(signed_headers),
            _sha256_hex(payload),
        ]
    )


def _parse_auth_fields(body: str) -> dict[str, str]:
    # Format: "Credential=AK.../date/region/service/aws4_request,
    #          SignedHeaders=host;x-amz-date, Signature=hex"
    out: dict[str, str] = {}
    for p in body.split(","):
        if "=" not in p:
            continue
        k, v = p.strip().split("=", 1)
        out[k.strip()] = v.strip()
    return out


async def require_sigv4_user(
    request: Request, db: AsyncSession = Depends(get_db)
) -> User:
    auth = request.headers.get("authorization", "")
    if not auth.startswith(ALGORITHM + " "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "sigv4 required")

    fields = _parse_auth_fields(auth[len(ALGORITHM) + 1 :])
    try:
        cred = fields["Credential"]
        signed_headers = fields["SignedHeaders"].split(";")
        provided_sig = fields["Signature"]
        access_key, date, region, service, terminator = cred.split("/")
    except (KeyError, ValueError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed authorization")

    if region != REGION or service != SERVICE or terminator != "aws4_request":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong scope")

    amz_date = request.headers.get("x-amz-date", "")
    try:
        sig_ts = datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "bad x-amz-date")
    if abs((datetime.now(UTC) - sig_ts).total_seconds()) > 300:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "timestamp skew")

    row = await db.scalar(
        select(AwsCredential).where(AwsCredential.access_key_id == access_key)
    )
    if not row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown access key")

    body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}
    canonical_q = _canonical_query(request.url.query)
    cr = _canonical_request(
        request.method, request.url.path, canonical_q, headers, signed_headers, body
    )
    credential_scope = f"{date}/{region}/{service}/aws4_request"
    sts = "\n".join(
        [ALGORITHM, amz_date, credential_scope, _sha256_hex(cr.encode("utf-8"))]
    )

    signing_key = _signing_key(row.secret_access_key, date, region, service)
    expected_sig = hmac.new(
        signing_key, sts.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if not safe_eq(expected_sig, provided_sig):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad signature")

    user = await db.get(User, row.user_id)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user gone")
    return user
