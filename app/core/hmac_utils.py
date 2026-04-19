import hashlib
import hmac


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Constant-time comparison so attackers can't use timing to guess signatures.
def safe_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)
