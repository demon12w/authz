# 14 — OAuth 2.0 Client Credentials Grant

## 1. Problem it solves

Service-to-service. There is no user. A backend job, a cron, a worker
needs to call an API — under its own identity, not on a user's behalf.
The Client Credentials grant (RFC 6749 §4.4) is the OAuth 2.0 answer:
the client authenticates to the AS with its own credentials and gets an
access token scoped to itself.

## 2. Mental model in 60 seconds

```
Client                      Auth Server
------                      -----------
POST /token
  grant_type=client_credentials
  client_id=...
  client_secret=...
  scope=read:invoices
                            <-> verify client_secret
                            <-> check requested scope is in client's allowed_scopes
            <- 200 { access_token, token_type:"Bearer", expires_in, scope }

Client -> Resource Server
  GET /api/...   Authorization: Bearer <access_token>
```

No user. No browser. No redirect. No refresh token (RFC 6749 §4.4.3 —
"refresh token SHOULD NOT be included"). When the access token expires,
the client just runs the grant again.

## 3. History

- **RFC 6749 §4.4 (2012).** Defined alongside the user-facing grants.
- **RFC 7521 / 7523 (2015).** Added "JWT Bearer assertion" as a stronger
  client authentication method — the client signs a JWT with its private
  key and sends it as `client_assertion`, instead of a shared
  `client_secret`. Preferred for high-trust integrations.
- **RFC 8705 (2020).** Mutual-TLS client authentication — TLS client
  cert proves identity instead of a secret.

The grant itself hasn't changed; what evolved is *how the client proves
who it is* at the `/token` endpoint.

## 4. How it works — first principles

1. **Pre-registration.** Out of band: the client obtains
   `(client_id, client_secret)` from the AS. In our lab, `POST
   /oauth2/clients` mints them and returns the secret once.
2. **Token request.** The client POSTs form-encoded:
   ```
   grant_type=client_credentials
   client_id=<id>
   client_secret=<secret>
   scope=<space-separated>
   ```
   RFC 6749 also allows HTTP Basic for `(client_id:client_secret)` in
   the `Authorization` header. Same effect.
3. **AS checks:**
   - Client exists and is confidential.
   - `verify_password(client_secret, client_secret_hash)` (we bcrypt the
     stored secret).
   - `client_credentials` is in `allowed_grant_types`.
   - Requested `scope` is a subset of `allowed_scopes`.
4. **AS issues** an opaque access token, no refresh, with `user_id =
   None`. The token's audience is "this client acting as itself."
5. **Resource server** validates the bearer the same way as any other
   OAuth 2.0 token. It will see `user_id is None` and must apply
   client-only authorization rules.

## 5. Code walkthrough

See [`app/auth/oauth2_provider.py`](../app/auth/oauth2_provider.py) and
[`app/routes/oauth2_provider.py`](../app/routes/oauth2_provider.py).

- The `/token` `client_credentials` branch is one line:
  `await issue_tokens(db, client_id, None, scope or "", with_refresh=False)`.
  `user_id=None` is the marker that says "no user — service identity."
- `with_refresh=False` follows the RFC's recommendation: there's nothing
  to refresh. Re-running the grant is the refresh.
- `require_oauth2_access` doesn't distinguish client-only from
  user-bound tokens. The protected endpoint
  ([`/oauth2/me`](../app/routes/oauth2_provider.py)) does — when
  `tok.user_id is None` it returns `{"client_only": True, ...}`. Real
  resource servers will branch their authorization logic the same way.

## 6. Drawbacks and attack surface

- **`client_secret` is bearer.** Whoever holds the secret can mint
  tokens. Treat it like a database password: store in a secret manager,
  never in source control or logs.
- **Scope creep into user data.** The single most common abuse: a
  client-credentials client is given a scope that lets it read *user*
  data without a user being present. The scope should describe the
  *service's* permissions on its own resources, not "read any user's
  inbox." Audit scopes for whether they make sense without a user.
- **No revocation surface for individual sessions.** All tokens issued
  to a client share the same provenance — to revoke "one session" you
  rotate the client secret, which kills everything. This is fine for
  m2m where there are no sessions per se.
- **No user binding for audit logs.** Every action looks like "client
  X did it." If you need per-task attribution, log a correlation ID
  alongside.
- **Long-lived secrets.** Rotation is operationally annoying. Push
  toward asymmetric (`client_assertion` with a JWT signed by the
  client's private key, RFC 7523) or mTLS (RFC 8705) when you can.

## 7. What came next

- **RFC 7523 client assertions:** the client signs a JWT with its
  private key, sends it as `client_assertion` +
  `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
  The AS verifies with the client's published public key. No shared
  secret.
- **RFC 8705 mTLS:** the TLS client cert is the credential. Cert
  rotation = credential rotation.
- **SPIFFE / SPIRE:** workload identity primitives that make
  `client_assertion`-style auth automatic for every workload.
- **OAuth 2.0 Token Exchange (RFC 8693):** when service A needs to call
  service B *on behalf of* a user whose token A holds, exchange grants
  let A trade the user's token for a downstream-scoped token. Strictly
  more powerful than client credentials when the call should retain
  user context.

## 8. When would you use it in 2026?

For every backend-to-backend call where there is no user. Cron jobs,
workers, event processors, service-mesh inter-service calls (when not
using mTLS-only), webhooks calling out to APIs.

If you're inside a service mesh with mTLS, you may not need OAuth at
all — the cert is the identity. But if you're crossing org boundaries
(SaaS → SaaS), client credentials is still the lingua franca.

## 9. Exercises

1. Register a confidential client allowing only `client_credentials`:
   ```
   POST /oauth2/clients
   {"name":"worker","redirect_uris":[],
    "allowed_grant_types":["client_credentials"],
    "allowed_scopes":["jobs:run"],"is_confidential":true}
   ```
2. POST `/oauth2/token` with
   `grant_type=client_credentials&client_id=...&client_secret=...&scope=jobs:run`.
   Receive an access token; note there is **no** refresh token.
3. Call `/oauth2/me` with the access token. Confirm
   `{"via":"oauth2","client_only":true,...}`.
4. Try the same `/token` call with the wrong secret. Observe
   `401 invalid client secret`.
5. Try `grant_type=authorization_code` against this client. Observe
   `400 unsupported_grant_type` because `authorization_code` is not in
   `allowed_grant_types`.
