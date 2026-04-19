import time
import uuid

import jwt

from app.config import settings


def encode_hs256(claims: dict, ttl_seconds: int) -> str:
    now = int(time.time())
    payload = {
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
        "jti": uuid.uuid4().hex,
        **claims,
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def decode_hs256(token: str) -> dict:
    # Will raise jwt.ExpiredSignatureError, jwt.InvalidTokenError, etc.
    return jwt.decode(token, settings.secret_key, algorithms=[settings.jwt_algorithm])
