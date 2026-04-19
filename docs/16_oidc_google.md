# 16 — OpenID Connect (Google)

## 1. Problem it solves

OAuth 2.0 answers "is this client allowed to call this API on behalf of
this user?" It does *not* answer "who is the user?"

OpenID Connect (OIDC, 2014) is a thin federated-identity layer on top
of OAuth 2.0. The provider returns an **`id_token`** alongside the
access token — a signed JWT whose claims (`sub`, `email`, `name`, …)
authenticate the user to the client. The access token still authorizes
calls to the userinfo / Gmail / Drive APIs; the id_token is what the
client uses to know "this is alice@example.com."

Google login is OIDC. So is Microsoft, Okta, Auth0, Keycloak by
default.

## 2. Mental model in 60 seconds

```
Client                                Google
------                                ------
1. verifier, challenge = PKCE pair
   state, nonce        = random 16-byte tokens

2. Browser -> /o/oauth2/v2/auth?
       response_type=code
       &client_id=...
       &redirect_uri=...
       &scope=openid email profile
       &state=<state>
       &nonce=<nonce>
       &code_challenge=<challenge>
       &code_challenge_method=S256
       &access_type=offline
       &prompt=consent

       <-> User logs in + consents

3. Browser <- 302 redirect_uri?code=...&state=...

4. Client -> POST /token
       grant_type=authorization_code
       &code=...&client_id=...&client_secret=...
       &redirect_uri=...&code_verifier=<verifier>

   Google -> { access_token, refresh_token, id_token, expires_in }

5. Client verifies id_token:
   - Fetch JWKS from /oauth2/v3/certs
   - Pick key by `kid` from JWT header
   - Verify RS256 signature
   - Check iss == https://accounts.google.com
   - Check aud == our client_id
   - Check exp > now
   - Check nonce == what we sent

6. id_token claims include sub, email, name, picture
```

`state` defeats CSRF (an attacker can't initiate a flow that ends in
the victim's session). `nonce` defeats id_token replay (an attacker
can't reuse a captured id_token in a fresh flow).

## 3. History

- **OpenID 1.0 / 2.0 (2005, 2007):** the original "log in with your URL"
  protocol. Pre-OAuth. Had its own crypto, never reached critical mass
  outside niche sites.
- **OpenID Connect 1.0 (Feb 2014):** rebuilt as OAuth 2.0 + id_token.
  Adoption exploded because it inherited OAuth's tooling.
- **Discovery (2014):** `/.well-known/openid-configuration` lets clients
  bootstrap from a single URL — token endpoint, JWKS URI, supported
  scopes, etc.
- **JWKS (RFC 7517):** the standard format for publishing the AS's
  public keys.
- **PAR / RAR / FAPI 2.0:** higher-assurance profiles for finance
  (open-banking-grade flows).

Google's implementation is the canonical OIDC reference, both because
of scale and because its docs are good. Treat
https://accounts.google.com/.well-known/openid-configuration as the
ground truth.

## 4. How it works — first principles

1. **Client setup.** Register an OAuth client in Google Cloud Console.
   You receive `(client_id, client_secret)`. You declare a
   `redirect_uri`. Google verifies the redirect_uri exactly on every
   call.
2. **Per-login state.** The client generates `state`, `nonce`, and a
   PKCE `(verifier, challenge)`. These are stashed somewhere only the
   client can read on the callback (signed cookie, server-side keyed
   store). In our lab we use an in-process dict keyed by `state` — fine
   for a single-process demo, replace with Redis or a DB for anything
   real.
3. **Authorize redirect.** Browser hits `accounts.google.com/o/oauth2/v2/auth?...`.
   Google authenticates the user and shows a consent screen for the
   requested scopes. `openid` triggers the id_token; `email profile`
   add the corresponding claims.
4. **Code redemption.** Server-side POST to
   `https://oauth2.googleapis.com/token`. We send `client_secret`
   *and* `code_verifier` — Google requires both.
5. **id_token verification.** This is the part most clients get wrong.
   The full sequence:
   - Read `kid` from the *unverified* header (it's metadata for key
     lookup, not yet trusted).
   - Fetch `https://www.googleapis.com/oauth2/v3/certs` (cache per
     `Cache-Control` headers; rotate within TTL).
   - Pick the JWK with matching `kid`.
   - Convert JWK → PEM via `RSAAlgorithm.from_jwk`.
   - `jwt.decode(id_token, key, algorithms=["RS256"], audience=client_id,
     issuer="https://accounts.google.com")` — PyJWT enforces `exp`,
     `aud`, `iss` automatically when those args are passed.
   - Compare `claims["nonce"]` to the value we stashed under `state`.
6. **Account linking.** Use `claims["sub"]` (Google's stable user id)
   as the federation key. Look up `(provider="google",
   provider_user_id=sub)` in `federated_identities`. If absent:
   match-or-create a local `User` (typically by `email`), then insert
   the link row. **Do not key federation on `email` alone** — Google
   guarantees `sub` is stable for the life of the account; `email` is
   not.
7. **Issue your own session.** The app does *not* keep using Google's
   tokens for its own session. Mint your own JWT (or session cookie)
   and use that for subsequent app calls. Google's tokens are kept only
   to call Google's APIs.

## 5. Code walkthrough

See [`app/auth/oidc_google.py`](../app/auth/oidc_google.py) and
[`app/routes/oidc_google.py`](../app/routes/oidc_google.py).

- `pkce_pair` produces verifier + S256 challenge in two lines —
  identical math to our provider's PKCE.
- `build_authz_url` includes `access_type=offline` + `prompt=consent`.
  Without these, Google does not return a `refresh_token` on
  re-consent. This trips up nearly every first OIDC integration.
- `verify_id_token` follows the exact "header → JWKS → key → decode →
  check nonce" sequence above. The PyJWT `decode` call already enforces
  `iss`, `aud`, `exp`, and `nbf` because we pass them explicitly.
- `_pending` in the route file is a teaching shortcut. In production
  use a signed cookie (with `state` as the key) or a short-lived DB
  row; the in-process dict will not survive multiple workers.
- The callback returns the app's own JWT (`mint_access_token`) plus
  the raw id_token claims for inspection. A real app would not return
  `id_claims` to the browser — they're shown here for pedagogy.

## 6. Drawbacks and attack surface

- **`alg` confusion.** Always pin `algorithms=["RS256"]` (or whatever
  Google publishes — currently RS256 + ES256). Never accept `none` or
  let HS256 sneak in; an attacker with the public key could forge a
  symmetric-signed token if you accept HS256.
- **`kid` trust.** The `kid` is in the unverified header. Treat it as a
  *suspect* lookup key: if `kid` is missing or unknown, fail closed.
- **JWKS cache.** Google rotates keys; honour `Cache-Control` and
  refresh on `kid` miss. Failing to refresh = your service rejects
  legitimate users for a few minutes after rotation. Caching forever =
  you're vulnerable if a key is compromised.
- **Nonce reuse.** Nonces must be single-use *and* bound to the flow
  that created them. Storing them in a per-user dict that survives the
  redirect is the bare minimum.
- **State CSRF.** `state` must come back unchanged. If you don't check,
  an attacker can stitch their Google account to the victim's app
  session.
- **Token theft.** id_token is short-lived (~1 hour) but contains PII.
  Don't store it; verify it once, extract claims, drop it. Persist the
  refresh_token if you actually need ongoing API access.
- **Account-hijack via email.** "Match-or-create by email" is an
  account hijack vector if your emails are not provider-verified.
  Google's `email_verified` claim is true for `@gmail.com` and Workspace
  accounts that have been verified — check it before merging accounts.
- **Discovery-document poisoning.** If you trust an AS's `/.well-known/`
  document blindly and it's served over a compromised CA, you're
  trusting whatever issuer URL it returns. Pin the issuer.

## 7. What came next

- **OIDC Discovery + Dynamic Client Registration** (RFC 7591) for
  programmatic onboarding.
- **OIDC Logout** (Front-Channel, Back-Channel, RP-Initiated) — telling
  the IdP and the RPs that the user logged out.
- **CIBA** (Client-Initiated Backchannel Authentication) — out-of-band
  approval flows used by banking.
- **FAPI 2.0** — the high-assurance profile for open banking. Mandates
  PAR, mTLS, JAR/JARM, sender-constrained tokens.
- **Verifiable Credentials / SIOPv2** — self-issued OIDC for
  decentralized identity. Still early-adopter as of 2026.

## 8. When would you use it in 2026?

For *any* "Sign in with X" where X has an OIDC IdP. Google, Microsoft,
Apple, Okta, Auth0, Keycloak — all OIDC.

If you're building a new IdP for your own users: ship OIDC. The libraries
are mature, the security review path is well-trodden, and any
SaaS-shaped consumer of your IdP will already have OIDC client code.

The one place you *don't* use OIDC is when the upstream provider doesn't
ship an id_token (GitHub — see [17](17_oauth2_github.md)). In that case
you fall back to "OAuth 2.0 access token + a `GET /user` call."

## 9. Exercises

1. Configure Google credentials in `.env`:
   ```
   GOOGLE_CLIENT_ID=...
   GOOGLE_CLIENT_SECRET=...
   GOOGLE_REDIRECT_URI=http://localhost:8000/oidc/google/callback
   ```
   Make sure the redirect URI matches the one registered in Google
   Cloud Console *exactly*.
2. Open `/oidc/google/login` in a browser. Walk through Google's
   consent screen.
3. After the redirect, inspect the JSON the callback returns. Notice
   `id_claims.sub`, `id_claims.email`, `id_claims.iss`,
   `id_claims.aud`. Take the `id_token` (visible in the network tab if
   you dump it) and paste at https://jwt.io to confirm RS256.
4. Refresh `/oidc/google/login` and *re-consent*. Confirm the response
   contains a fresh `id_token` with a new `nonce`.
5. Tamper with the verification: in `verify_id_token`, replace the
   `audience=settings.google_client_id` argument with a wrong value.
   Re-run the flow. Observe a 401 from PyJWT's audience check. Revert.
6. Replace `_pending` with a Postgres-backed table:
   `pending_oauth_states(state PK, nonce, verifier, created_at)` with
   a 10-minute TTL. Why this matters: in-memory state breaks the moment
   you scale to two workers.
