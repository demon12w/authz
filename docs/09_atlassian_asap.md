# 09 — Atlassian ASAP

## 1. Problem it solves

Service-to-service auth inside a microservice mesh, *without* shared
secrets between every pair of services. Asymmetric JWT: the caller signs
with its private key; the callee verifies with the caller's published
public key.

## 2. Mental model in 60 seconds

```
Caller (issuer) holds: (kid, private_key)
Callee holds:          map of kid -> public_key (via a key server / JWKS)

header : { "alg":"RS256", "kid":"my-svc/key1" }
payload: { "iss":"my-svc", "sub":"my-svc", "aud":"target-svc",
           "iat":..., "nbf":..., "exp":..., "jti":"..." }
signature: RS256(header.payload, private_key)

Authorization: Bearer <jwt>

Callee:
  1. unverified_header(token) -> read kid
  2. fetch public key for kid
  3. verify RS256 signature
  4. check iss/aud/exp/nbf
  5. (jti, iss) must be fresh -> block replay
```

## 3. History

- Designed inside **Atlassian** for their microservice fleet. Name expands
  to **A**tlassian **S**-t-**S** (service-to-service) **A**uthentication
  **P**rotocol.
- Sometimes called "ASAP JWT" or "Atlassian S2S JWT."
- Not an RFC — Atlassian spec. But the shape (asymmetric JWT with JWKS
  lookup) is a pattern many orgs converge on independently.

## 4. How it works — first principles

1. Each issuer (service) generates an RSA keypair. The public key is
   published at a well-known URL (our
   `/asap/.well-known/asap/<issuer>/<key_name>.pem` endpoint in the lab —
   real setups use JWKS).
2. To call another service, the issuer signs a short-lived RS256 JWT with
   claims:
   - `iss`: the issuer service name.
   - `aud`: the target service name.
   - `sub`: usually = `iss` for pure S2S.
   - `exp`: very short (≤60s).
   - `jti`: unique per token.
3. Caller sends `Authorization: Bearer <jwt>`.
4. Receiver:
   - Reads `kid` from the *unverified* JWT header.
   - Looks up public key.
   - Verifies signature, then claims.
   - Checks `jti` hasn't been used (replay).

## 5. Code walkthrough

See [`app/auth/atlassian_asap.py`](../app/auth/atlassian_asap.py) and
[`app/routes/atlassian_asap.py`](../app/routes/atlassian_asap.py).

- `require_asap` does `jwt.get_unverified_header` first. **Never** trust
  the payload before verifying — the `kid` is metadata for key lookup,
  not a trust assertion.
- We bind `kid.issuer` to `claims.iss` explicitly. If the keypair was
  registered under issuer `narrate-worker` but the token claims
  `iss=narrate-admin`, we reject — this stops issuer-confusion when one
  service holds multiple `kid`s.
- The lab stores the private key in the DB (`/asap/register-issuer`) for
  convenience so the same server can mint demo tokens. Real issuers *only*
  hold their own private key and never publish it.

## 6. Drawbacks and attack surface

- **Key publication infra.** Every issuer needs a stable, authenticated
  endpoint for its public keys. Rotation is a publish-and-wait dance.
- **JWKS caching.** Receivers cache the public key set. Rotations must
  co-exist for at least one cache TTL. Forget this and you outage the
  fleet.
- **`alg` confusion.** Same as Bearer JWT: always pin `algorithms=["RS256"]`.
  If you accept `["RS256","HS256"]` and someone sends a token with `alg:
  HS256` signed with your public key as the shared secret, you just
  validated an attacker's token.
- **`kid` trust.** The `kid` is in the unverified header. Your key lookup
  must treat `kid` as a *suspect* identifier and verify the resulting key
  chain before you trust the signed token.
- **Replay:** use `jti` + a short TTL. Our lab stores `jti` in the shared
  `used_nonces` table with `context="asap"`.
- **Clock skew.** With `exp ≤ 60s`, receivers need synchronized clocks.

## 7. What came next

- **SPIFFE / SPIRE** formalizes the workload identity side: short-lived
  SVIDs (X.509 or JWT) issued by an agent per workload.
- **Mutual TLS** reintroduced as the default inside service meshes
  (Istio, Linkerd).
- **OAuth 2.0 client credentials with JWT assertion (RFC 7523)** is the
  standards-track equivalent.

## 8. When would you still use it in 2026?

If you're an Atlassian integrator: yes, that's the protocol. Otherwise,
reach for:

- mTLS (preferred in-mesh).
- RFC 7523 (OAuth 2.0 + JWT assertion) if you want interop.

ASAP is a reasonable bootstrap when you need *something* asymmetric and
don't have a service mesh yet — the mechanics transfer cleanly to its
replacements.

## 9. Exercises

1. `POST /asap/register-issuer` with `{"issuer":"narrate-worker"}`. Save
   the returned `kid`.
2. `POST /asap/mint-token` with same payload. Copy the JWT.
3. `GET /asap/whoami` with `Authorization: Bearer <jwt>`. See
   `{"issuer":"narrate-worker","via":"asap"}`.
4. Send the same token a second time (`jti` replay). Observe the reject.
5. Mint a token with `aud="wrong-service"`. Observe the `audience`
   claim rejection from PyJWT.
