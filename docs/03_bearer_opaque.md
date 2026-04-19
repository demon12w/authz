# 03 — Bearer Token (opaque)

## 1. Problem it solves

"I want a revocable, scope-limited credential a client can attach to every
request, without re-sending the password." RFC 6750 (2012).

## 2. Mental model in 60 seconds

```
Client -> Server:  POST /bearer-opaque/login {"username":"alice","password":"pw"}
Server -> Client:  200 {"access_token":"Jt5...","expires_in":3600}
Client -> Server:  GET /bearer-opaque/whoami
                   Authorization: Bearer Jt5...
Server:            sha256(token) -> row lookup -> user
Server -> Client:  200 {"id":1,"via":"bearer-opaque"}
```

## 3. History

- **RFC 6750 (2012)** — "The OAuth 2.0 Authorization Framework: Bearer
  Token Usage." Defines the `Authorization: Bearer <token>` syntax.
- Predecessor: Basic, Digest, `Authorization: Token <x>` conventions.
- Weakness it fixed vs Basic: token ≠ password, so leaking a token doesn't
  leak the account credential, and tokens can be revoked/rotated.

## 4. How it works — first principles

1. Client authenticates once (password, OAuth flow, etc.) to a token
   endpoint.
2. Server generates a high-entropy random string (~256 bits) and stores
   `sha256(token)` in the DB along with user id, expiry, and revoke flag.
3. Client stores the raw token and sends it on every request in
   `Authorization: Bearer <token>`.
4. On each request, server computes `sha256(presented_token)` and looks up
   the row. If found, not revoked, not expired → authenticated.
5. Logout / revocation: flip `revoked = true` on the row.

Wire format:

```
Authorization: Bearer 0p3ci4LT0kEN2345...
```

## 5. Code walkthrough

See [`app/auth/bearer_opaque.py`](../app/auth/bearer_opaque.py) and
[`app/routes/bearer_opaque.py`](../app/routes/bearer_opaque.py).

- `_hash_token` is sha256, not bcrypt. The token is random, not
  password-derived — there's no dictionary-attack surface, so a single
  pass of sha256 is enough and many orders of magnitude cheaper.
- `mint_opaque_token` uses `secrets.token_urlsafe(32)` → ~256 bits of
  entropy. Anything noticeably less is not safe.
- `require_opaque_user` eagerly rejects revoked and expired tokens. Many
  naive implementations forget one of those checks.
- `/logout` revokes **all** tokens for the user for simplicity; production
  would revoke the specific token whose hash matched the one presented.

## 6. Drawbacks and attack surface

- **Transport:** bearer tokens are bearer — whoever has it is authenticated.
  TLS is mandatory. Cookies with `Secure`, `HttpOnly`, `SameSite=Lax` are
  often better than localStorage for browser clients.
- **Storage on server:** store only the hash. Never log the raw token.
- **Replay:** no per-request signing → whoever captures a token wins until
  it expires or is revoked.
- **Revocation:** the advantage over JWT. DB-backed, one-row flip.
- **DB load:** one lookup per request. Cache (Redis) in front of it for
  high-traffic services.
- **Token leakage:** check browser history, referer leaks, logs, analytics.
  Tokens in URLs (`?access_token=...`) are the classic footgun.

## 7. What came next

- **JWT bearer** traded revocability for performance. Same transport,
  different validation.
- **mTLS-bound tokens** (RFC 8705) and **DPoP** (RFC 9449) attempt to
  re-introduce proof-of-possession so a stolen token isn't instantly
  replayable.

## 8. When would you still use it in 2026?

Default choice for session tokens on a single service or small fleet. Pair
with a cache so the DB hit is cheap. Reach for JWT only when you actually
need statelessness (e.g., horizontally scaled services that can't share a
session DB).

## 9. Exercises

1. Log in, then `DELETE` the `opaque_tokens` row for your user directly in
   the DB. Next request with the same token → `401`. Instant revocation.
2. Leak the token into a URL. Search your server's access logs for it.
   Observe how easy it is to grep out. Don't do this in real life.
3. Edit `mint_opaque_token` to use `secrets.token_urlsafe(4)` (32 bits).
   Write a simple loop that tries random tokens against `/whoami` and
   notice how quickly it hits. Entropy is the whole game.
