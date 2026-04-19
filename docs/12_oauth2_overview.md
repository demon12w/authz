# 12 — OAuth 2.0 Overview

## 1. Problem it solves

Same as OAuth 1.0: let a user delegate access to their resources on a
provider without handing over their password. OAuth 2.0's innovation was
simplifying the crypto: "use TLS instead of per-request signing" — which
in 2012 was controversial but in retrospect was right for adoption.

## 2. Roles and core endpoints

| Role | What it is |
|---|---|
| Resource Owner | The end user. |
| Client | The app asking for access on the user's behalf. |
| Authorization Server (AS) | Issues tokens after user consent. |
| Resource Server (RS) | Owns the data; accepts access tokens. |

Endpoints:

| Endpoint | Purpose |
|---|---|
| `/authorize` | User-facing: login + consent, returns a code via redirect. |
| `/token` | Client-facing: trades code / password / refresh for tokens. |
| `/revoke` (RFC 7009) | Invalidate a token. |
| `/introspect` (RFC 7662) | AS tells RS "is this token valid? what scope?" |
| `/.well-known/openid-configuration` | Discovery (OIDC). |

## 3. Grant types — the decision tree

```
Client has a user in front of it?
  yes -> Authorization Code + PKCE       (RFC 6749 + 7636)
  no  -> Client has a user's password?
           yes -> Password (deprecated in OAuth 2.1, avoid)
           no  -> Client Credentials      (m2m, no user)

Need long-lived sessions from a short-lived access token?
  yes -> pair with Refresh Token grant
```

Historical grants you should *not* use in 2026:

- **Implicit (`response_type=token`)** — deprecated. Replaced by Auth
  Code + PKCE even for SPAs.
- **Password (ROPC)** — deprecated in OAuth 2.1. The client sees the
  user's password, which defeats OAuth's whole purpose.

## 4. The three relevant RFCs

- **RFC 6749 (2012)** — core framework.
- **RFC 6750 (2012)** — bearer token usage.
- **RFC 7636 (2015)** — PKCE.

And the modern follow-ups:

- RFC 8252: Native app best practices (system browser, PKCE mandatory).
- RFC 9068: JWT Profile for OAuth 2.0 Access Tokens.
- RFC 8414: Authorization Server Metadata discovery.
- RFC 9449: DPoP (holder-of-key for bearer tokens).
- OAuth 2.1 draft (as of 2026): consolidates best practices; drops
  Implicit and Password grants; mandates PKCE.

## 5. Code walkthrough

See [`app/auth/oauth2_provider.py`](../app/auth/oauth2_provider.py) and
[`app/routes/oauth2_provider.py`](../app/routes/oauth2_provider.py).

- `register_client` supports confidential (bcrypt-hashed `client_secret`)
  and public clients (no secret).
- `/authorize` renders an HTML form. Real providers render their full
  login UX here.
- `/token` is the one endpoint with a giant if/elif on `grant_type`. Each
  branch handles one grant. Reading them in order is the cleanest way to
  internalize the grant differences.
- Refresh rotation: we revoke the presented refresh token as we issue the
  next one. Defence against refresh-token theft.

## 6. Drawbacks and attack surface

- **Bearer tokens are bearer.** Steal one, use one. TLS is mandatory;
  DPoP / mTLS bind help.
- **Authorization code interception:** mitigated by PKCE.
- **Redirect-URI confusion:** AS must strictly match `redirect_uri`
  against the client's registered list. Loose matching is the root of
  dozens of real CVEs.
- **Open redirector on `state`:** AS should treat `redirect_uri` as
  exact-match only. Our lab does this.
- **Mix-up attacks** (RFC draft): when a client supports multiple
  providers, the provider identifier in the callback can be spoofed.
  Use provider-specific callback URLs or include `iss` in the callback.
- **CSRF on `/authorize`:** clients must generate `state` and verify on
  return.
- **Scope creep:** clients tend to ask for more than they need. Providers
  should narrow scopes at consent time.

## 7. What came next

OAuth 2.0 is still the framework. The evolution has been:

- OIDC (federated identity on top).
- DPoP (proof-of-possession).
- Rich Authorization Requests (RAR) for structured scopes.
- Step-up authentication via `acr_values`.
- Device Authorization Grant (RFC 8628) for TVs / CLI tools.

## 8. When would you use it in 2026?

Everywhere you do delegation. Every new API that supports third-party
integrations ships OAuth 2.0 + PKCE. If you're also answering "who is the
user?", ship OIDC (next file).

## 9. Exercises

1. Register a confidential client with
   `allowed_grant_types=["authorization_code", "refresh_token"]` and
   `redirect_uris=["http://localhost:9000/cb"]`.
2. Compute a PKCE pair (verifier + S256 challenge). Redirect your browser
   to `/oauth2/authorize?response_type=code&...`. Approve.
3. Copy the `code` from the redirect. POST to `/oauth2/token` with
   `grant_type=authorization_code`, `code=...`, `code_verifier=...`,
   `redirect_uri=...`, client creds. Receive tokens.
4. Call `/oauth2/me` with the access token. Confirm `"via":"oauth2"`.
5. Retry `/oauth2/token` with a *wrong* `code_verifier`. Observe
   `400 pkce failure`.
