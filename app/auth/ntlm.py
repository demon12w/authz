"""NTLMv2 handshake primitives — educational only.

Real NTLM in front of a web app terminates at IIS or an nginx module that can
talk to Active Directory. Pure Python NTLM over FastAPI is not a deployment
path. We implement the response-computation primitives so NARRATE can see the
math (MD4 of UTF-16LE password, HMAC-MD5 key derivation, challenge/response).

If OpenSSL's legacy provider is off on your system, ``hashlib.new("md4")``
raises; install ``pycryptodome`` or enable the legacy provider. See
``docs/10_ntlm.md``.
"""

import hashlib
import hmac
import os
import struct
import time


def _md4(data: bytes) -> bytes:
    try:
        return hashlib.new("md4", data).digest()
    except ValueError as e:
        # OpenSSL 3+ disables MD4 by default unless the legacy provider is loaded.
        # Fallback path: try pycryptodome if it's installed.
        try:
            from Crypto.Hash import MD4  # type: ignore[import-not-found]

            h = MD4.new()
            h.update(data)
            return h.digest()
        except ImportError:
            raise RuntimeError(
                "MD4 unavailable: enable the OpenSSL legacy provider or pip install pycryptodome"
            ) from e


def ntlm_hash(password: str) -> bytes:
    return _md4(password.encode("utf-16le"))


def ntlmv2_hash(username: str, domain: str, password: str) -> bytes:
    # [MS-NLMP] §3.3.2 — HMAC-MD5(NTLM hash, UPPER(user) || domain), all UTF-16LE.
    h = ntlm_hash(password)
    return hmac.new(
        h, (username.upper() + domain).encode("utf-16le"), hashlib.md5
    ).digest()


def build_client_challenge_blob(target_info: bytes = b"") -> bytes:
    # Simplified blob: header + timestamp + client_nonce + target info.
    # Timestamp is Windows FILETIME (100-ns ticks since 1601).
    timestamp = struct.pack("<Q", int(time.time() * 10_000_000) + 116444736000000000)
    client_nonce = os.urandom(8)
    return (
        b"\x01\x01"
        + b"\x00" * 6
        + timestamp
        + client_nonce
        + b"\x00" * 4
        + target_info
        + b"\x00" * 4
    )


def compute_nt_proof(ntlmv2_h: bytes, server_challenge: bytes, blob: bytes) -> bytes:
    return hmac.new(ntlmv2_h, server_challenge + blob, hashlib.md5).digest()
