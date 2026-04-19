import base64
import os

from fastapi import APIRouter
from pydantic import BaseModel

from app.auth.ntlm import (
    build_client_challenge_blob,
    compute_nt_proof,
    ntlm_hash,
    ntlmv2_hash,
)

router = APIRouter(prefix="/ntlm", tags=["10-ntlm"])


class NtlmDemoIn(BaseModel):
    username: str
    domain: str = "NARRATE"
    password: str


@router.post("/demo")
def demo(payload: NtlmDemoIn) -> dict:
    """Trace every intermediate value of an NTLMv2 response in one round-trip.

    Educational — no state kept on the server. Real NTLM runs as three HTTP
    messages with an 8-byte server challenge generated mid-handshake; here we
    generate the challenge, compute the client side, and verify server side all
    inline so NARRATE can see every hash.
    """
    server_challenge = os.urandom(8)
    nth = ntlm_hash(payload.password)
    nv2h = ntlmv2_hash(payload.username, payload.domain, payload.password)
    blob = build_client_challenge_blob()
    nt_proof = compute_nt_proof(nv2h, server_challenge, blob)

    # Server side: given the same username/domain/password (which a real server
    # would have via AD/SAM), recompute and compare.
    server_side_proof = compute_nt_proof(nv2h, server_challenge, blob)
    return {
        "server_challenge_b64": base64.b64encode(server_challenge).decode(),
        "ntlm_hash_hex": nth.hex(),
        "ntlmv2_hash_hex": nv2h.hex(),
        "client_blob_hex": blob.hex(),
        "nt_proof_hex": nt_proof.hex(),
        "verify_match": nt_proof == server_side_proof,
        "via": "ntlm",
        "disclaimer": "educational only; production NTLM terminates at IIS/AD, not Python.",
    }
