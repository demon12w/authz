# 04 — Bearer Token (JWT)

## 1. Problem it solves

Opaque bearer tokens require one DB hit per request. JWTs let the server
*verify* the token cryptographically, without storage, so horizontal scaling
is trivially cheap. The cost is that revocation becomes hard.

## 2. Mental model in 60 seconds

```
header.payload.signature    (all base64url, dots between)

header   = {"alg":"HS256","typ":"JWT"}
payload  = {"sub":"1","typ":"access","iat":...,"exp":..., "jti":"..."}
signature = HMAC-SHA256(secret, base64url(header) + "." + base64url(payload))

Client -> Server:  Authorization: Bearer <h>.<p>.<s>
Server:            verify signature; check exp; read sub  (NO DB)
```

## 3. History

- **RFC 7519 (2015)** — JWT.
- **RFC 7515 / 7516 / 7517** — JWS, JWE, JWK.
- Predecessor as a bearer shape: SAML assertions, opaque bearer tokens.
- What JWT brought: a compact, URL-safe, cryptographically-verifiable
  self-contained claims container.

## 4. How it works — first principles

1. `encode_hs256` (see [`app/core/jwt_utils.py`](../app/core/jwt_utils.py))
   builds the payload with standard claims: `iat`, `nbf`, `exp`, `jti`, plus
   our `typ` and `sub`.
2. HS256 signs with a shared `secret_key`. RS256 / ES256 sign with a private
   key; verification uses the matching public key.
3. The token is sent as a normal bearer in `Authorization: Bearer ...`.
4. On verify, we check signature + `exp` + `typ`. If any fail → `401`.

## 5. Code walkthrough

See [`app/auth/bearer_jwt.py`](../app/auth/bearer_jwt.py) and
[`app/routes/bearer_jwt.py`](../app/routes/bearer_jwt.py).

- `require_jwt_user` rejects tokens with `typ != "access"` so a stolen
  refresh token can't be used against protected routes.
- `mint_refresh_token` has a 30-day TTL; access has 15 min. That's the
  short-TTL-access + long-refresh pattern.
- `/refresh` accepts only `typ=refresh`. Production would also rotate the
  refresh token on each use (issue new refresh, revoke old) — we skip that
  here per the plan.

## 6. Drawbacks and attack surface

- **Revocation:** hard. Options:
  - Short TTL + refresh token (we do this).
  - `jti` blocklist in Redis / DB (bring back the DB hit you were avoiding).
  - Rotate signing key (nukes everyone's tokens).
- **`alg=none`:** classic CVE-2015-2951. A bug in old libraries accepted
  tokens with the algorithm set to `none` and no signature. `PyJWT` refuses
  this by default when you pass `algorithms=[...]`.
- **Key confusion RS256 ↔ HS256:** if a verifier accepts either and you
  hand it a public RSA key as the "secret", an attacker can sign HS256
  tokens using the public key. Always pin a single algorithm.
- **Claim validation:** if you forget `aud` / `iss` / `exp`, your JWT is a
  bearer token without revocation. Worst of both worlds.
- **Token size:** JWTs are fat compared to opaque tokens. Many cookies on
  every request.
- **Leaked signing key:** game over for the whole fleet. Key rotation
  plans are a requirement, not a nice-to-have.
- **Claim confusion:** `sub` should be a stable opaque ID, never an email
  (emails change). NARRATE: always `sub = user.id`.

## 7. What came next

- **OIDC `id_token`:** JWT shape, signed with RS256 by the IdP. Pushed JWTs
  to ubiquity.
- **DPoP (RFC 9449):** binds a JWT to a holder-of-key proof in a follow-up
  `DPoP` header so a stolen access JWT alone isn't enough.
- **mTLS-bound access tokens (RFC 8705):** binds the JWT to the client's
  TLS cert fingerprint.

## 8. When would you still use it in 2026?

Most places. JWT is the default for:

- Cross-service access tokens in a microservice mesh.
- SPAs talking to a BFF.
- Short-lived sessions where you can tolerate "revocation = wait for TTL."

Reach for opaque tokens when revocation is first-class (banking, admin
sessions, anything with a "log everyone out" button that must be
instantaneous).

## 9. Exercises

1. Log in. Paste the access token into jwt.io and observe the claims.
   Notice the signature section says `HS256` and the UI lets you enter the
   secret to verify locally.
2. Decode your refresh token and submit it to `/bearer-jwt/whoami`. It
   should return `401 wrong token type` — the `typ` check in the code.
3. Create a token with `alg: none` manually (JSON-encode header+payload,
   base64url, leave signature empty). Send it to `/whoami`. PyJWT should
   reject it.
4. Flip `SECRET_KEY` in `.env` and restart. All outstanding tokens become
   invalid at once — that's the "rotate signing key" revocation strategy.
