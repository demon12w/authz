# 05 — API Key

## 1. Problem it solves

"I'm a service (not a human), I need a long-lived credential to call an
API." Same transport family as Bearer, but designed for service-to-service
integrations where a password + 2FA doesn't fit.

## 2. Mental model in 60 seconds

```
Admin mints:     key_id=akid_XYZ, secret=sk_ABC...   (secret shown once)
Server stores:   (key_id, sha256(secret), user_id, scopes, revoked, expires_at)

Client -> Server:  GET /api-key/whoami
                   X-Api-Key-Id: akid_XYZ
                   X-Api-Key-Secret: sk_ABC...
Server:           lookup by key_id, compare sha256(secret), check revoked/expires
Server -> Client:  200 {"via":"api-key"}
```

## 3. History

- No single RFC — vendor convention across AWS, Stripe, Twilio, GitHub,
  everyone. Two common shapes:
  1. **Single-secret** (`Authorization: Api-Key sk_...`).
  2. **Id + secret** (`X-Api-Key-Id`, `X-Api-Key-Secret`) — this lab.
- Predecessor: HTTP Basic for services. Keys are what Basic wanted to be.

## 4. How it works — first principles

1. Admin endpoint mints `(key_id, secret)`. Store `sha256(secret)`. Return
   the raw secret **exactly once** — customers must persist it or rotate.
2. Client sends both halves on every request.
3. Server looks up by `key_id`, constant-time-compares
   `sha256(provided_secret)` with the stored hash, checks `revoked` and
   `expires_at`.
4. Log only `key_id` on every call. Never log `secret`.

## 5. Code walkthrough

See [`app/auth/api_key.py`](../app/auth/api_key.py) and
[`app/routes/api_key.py`](../app/routes/api_key.py).

- `mint_api_key` returns the raw secret to the caller and the route wraps
  that with a `"warning": "secret shown once"` payload. The only moment the
  secret exists in cleartext on the server is during this response.
- `require_api_key_user` uses `safe_eq` (constant-time compare) on the
  hashes to defeat timing side channels.
- We reuse `require_jwt_user` to protect `/api-key/mint` — users log in
  (strong auth) to mint long-lived service creds (weaker auth by nature).
  That's a common real-world separation.

## 6. Drawbacks and attack surface

- **Transport:** TLS, always. A logged or leaked key is an instant bypass.
- **Scopes:** put scopes on the key at mint time and enforce them at the
  route level. "Full-access" keys are a security smell.
- **Rotation:** make it one-click. If rotating breaks customers, they
  won't rotate. Support overlapping validity during rotation.
- **Key sprawl:** name every key at mint (`payments-prod`, `analytics-rw`)
  so revoke-by-name is possible years later.
- **Detectable prefix:** prefixes like `sk_live_` and `sk_test_` help
  GitHub's secret scanner catch them in commits. Use one.
- **No per-request signing:** same as opaque bearer — replay is only
  mitigated by TLS. For stronger guarantees, promote to SigV4 / Hawk.

## 7. What came next

- **Signed requests (SigV4, Hawk, EdgeGrid)** when replay resistance matters.
- **Short-lived scoped JWTs issued by an IdP** for service-to-service inside
  a mesh (mTLS is a good complement).
- **Workload identity** (AWS IAM Roles for Anything, GCP Workload Identity
  Federation) eliminates long-lived keys entirely — the caller proves its
  identity via platform attestation and exchanges it for a short-lived
  token per call.

## 8. When would you still use it in 2026?

Still the default for public third-party integrations. When your customer
is "anyone with curl," API keys are the least-friction credential shape.

Move off them for:

- Internal service-to-service (prefer mTLS or workload identity).
- First-party mobile apps (prefer OAuth2 + PKCE).

## 9. Exercises

1. `/signup` → log in via JWT → `/api-key/mint` → use the returned creds
   against `/api-key/whoami`. Confirm `"via":"api-key"`.
2. Rotate: mint a second key, update your client, revoke the first (flip
   `revoked` in Postgres). Observe zero downtime because of overlap.
3. Try submitting the `X-Api-Key-Id` with the wrong secret. Watch the 401.
4. Grep the access log for `X-Api-Key-Secret`. If your proxy is logging
   it, fix that.
