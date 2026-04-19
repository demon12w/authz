# 13 — OAuth 2.0 Authorization Code + PKCE

## 1. Problem it solves

The Authorization Code grant is OAuth 2.0's only recommended grant for
user-facing clients. It keeps the access token off the front channel
(browser address bar / referer headers) by returning a short-lived `code`
to the redirect URI and exchanging it for tokens on the back channel.

PKCE (RFC 7636) closes the remaining hole: on mobile/desktop and SPAs the
redirect URI is delivered to the OS via a custom scheme or loopback
listener, so a malicious app on the same device can race the legitimate
client to receive the `code`. Without PKCE, that intercepted code is
redeemable for tokens. With PKCE, the attacker is missing the
`code_verifier` that only the legitimate client knows.

## 2. Mental model in 60 seconds

```
Client                                Auth Server
------                                -----------
1. verifier = random(43..128 chars)
   challenge = b64url(SHA-256(verifier))

2. Browser -> /authorize?
       response_type=code
       &client_id=...
       &redirect_uri=...
       &scope=...
       &state=<csrf>
       &code_challenge=<challenge>
       &code_challenge_method=S256

       <-> User logs in + consents

3. Browser <- 302 redirect_uri?code=...&state=<csrf>

4. Client -> POST /token   (back channel)
       grant_type=authorization_code
       &code=...
       &redirect_uri=... (must match step 2)
       &client_id=...
       &client_secret=...   (confidential clients only)
       &code_verifier=<verifier>

5. AS verifies b64url(SHA-256(code_verifier)) == stored challenge
   AS verifies code is fresh, single-use, bound to (client_id, redirect_uri)
   AS issues { access_token, refresh_token, expires_in, scope, token_type }
```

`state` is the client's CSRF defence — the AS echoes it back, the client
checks it matches the value it stored before the redirect.

## 3. History

- **RFC 6749 (2012)** introduced the Authorization Code grant.
- **RFC 7636 (2015)** added PKCE, originally aimed at native apps.
- **RFC 8252 (2017)** said native apps must use PKCE and the system
  browser, not an embedded webview.
- **OAuth 2.0 for Browser-Based Apps (draft → BCP)** extended PKCE to
  SPAs after the Implicit grant was deprecated.
- **OAuth 2.1 (2026 draft)** makes PKCE mandatory for *every* client
  using the Authorization Code grant — confidential or public.

The "why every client" answer is defence-in-depth: even if an attacker
captures the code (via a compromised proxy, log file, or browser
extension), without the verifier the code is dead.

## 4. How it works — first principles

1. **PKCE pair:** client picks a high-entropy random string
   (`code_verifier`), and computes
   `code_challenge = base64url(SHA-256(code_verifier))` with no
   padding. Stores the verifier locally. Sends only the challenge.
2. **Authorize request:** client opens the user's browser at
   `/authorize` with `response_type=code`, the challenge, and a
   client-generated `state` value.
3. **Login + consent:** AS authenticates the user and shows what the
   client is asking for. On approval, AS mints a single-use `code`,
   binds `(client_id, redirect_uri, code_challenge, user_id, scope)` to
   it, sets a short TTL (≤5 min in our lab; spec says ≤10 min).
4. **Redirect back:** AS 302s the browser to
   `redirect_uri?code=...&state=...`. Browser-only data — never
   includes a token.
5. **Code exchange:** client POSTs to `/token` with `code`,
   `code_verifier`, the original `redirect_uri`, and (if confidential)
   its `client_secret`. AS rebuilds
   `b64url(SHA-256(verifier))`, constant-time-compares to the stored
   challenge, marks the code used, issues tokens.
6. **Resource calls:** client uses the access token as
   `Authorization: Bearer <at>`. When it expires, the client refreshes.

Failure modes the AS must enforce:

- `code` already `used` → reject (single-use).
- `code` expired → reject.
- `code.client_id != client_id` from the token call → reject.
- `code.redirect_uri != redirect_uri` from the token call → reject.
- PKCE verification fails → 400 `pkce failure`.

## 5. Code walkthrough

See [`app/auth/oauth2_provider.py`](../app/auth/oauth2_provider.py) and
[`app/routes/oauth2_provider.py`](../app/routes/oauth2_provider.py).

- `pkce_verify` handles both `S256` and `plain`. `plain` exists in
  RFC 7636 §4.4 only for clients that genuinely cannot SHA-256; reject
  it in production by refusing `code_challenge_method != "S256"` at the
  `/authorize` endpoint.
- The `/authorize` POST handler binds `code → (client_id, redirect_uri,
  code_challenge, code_challenge_method, user_id, scope)` with a 5-minute
  TTL. The `redirect_uri` echoed in the redirect must match what's stored
  here on the next leg.
- The `/token` `authorization_code` branch checks: code freshness,
  single-use (`ac.used`), `client_id` binding, `redirect_uri` binding,
  PKCE. Each is its own bullet because each is its own CVE family.
- `issue_tokens` mints opaque tokens (`at_…`, `rt_…`) and only stores
  `sha256(token)` — the DB never holds the bearer secret. If the DB
  leaks, attackers cannot replay tokens without also breaking SHA-256.

## 6. Drawbacks and attack surface

- **Redirect URI confusion.** Loose matching (substring, prefix, trailing
  slash tolerance) is the most common OAuth CVE family. Match
  `redirect_uri` exactly against the registered list.
- **Open redirector.** If the AS's own login page leaks `state` to
  arbitrary URLs, attackers can hijack flows. Treat `redirect_uri` as
  exact-string-only.
- **Code reuse.** Each code must be single-use *and* every reuse should
  invalidate any tokens previously issued from that code (RFC 6749
  §4.1.2). Our lab marks `ac.used = True` but does not yet revoke the
  derived token on reuse — flag for production hardening.
- **Mix-up attack.** If your client supports multiple AS providers, an
  attacker can trick the client into believing the response came from
  AS-A when it came from AS-B. Defences: provider-specific callback
  URLs, or `iss` parameter (RFC 9207).
- **CSRF via `state`.** If the client doesn't generate and verify
  `state`, an attacker can stitch the victim's session to the attacker's
  account. `state` is a client responsibility, not an AS one.
- **Refresh token theft.** Mitigated by rotation: revoke the presented
  refresh token as we issue the next one. Our `/token` `refresh_token`
  branch does this.
- **Code in browser history / referer.** The `code` is in the redirect
  URL; some referer headers can leak it. Short TTL and single-use
  binding limit damage.

## 7. What came next

- **OAuth 2.1** consolidates: PKCE mandatory for every client using
  authorization code; Implicit and Password grants removed; redirect URI
  exact match required.
- **DPoP (RFC 9449)** binds the access token to a client-held key, so a
  stolen bearer is no longer a stolen credential.
- **mTLS-bound tokens (RFC 8705)** for confidential clients in
  high-security environments.
- **Pushed Authorization Requests (PAR, RFC 9126)** move the authorize
  parameters off the URL into a back-channel POST — useful when the
  request is sensitive (e.g., contains structured authorization
  details).

## 8. When would you use it in 2026?

Always, for any client that has a user. Public web SPAs, mobile apps,
desktop apps, server-rendered web apps — all use Authorization Code +
PKCE. Public clients (no `client_secret`) just rely on PKCE for the
proof-of-possession; confidential clients (server-rendered apps) use
both.

## 9. Exercises

1. Register a confidential client:
   ```
   POST /oauth2/clients
   {"name":"demo","redirect_uris":["http://localhost:9000/cb"],
    "allowed_grant_types":["authorization_code","refresh_token"],
    "allowed_scopes":["read","write"],"is_confidential":true}
   ```
   Save `client_id` and `client_secret`.
2. Compute a PKCE pair in Python:
   ```python
   import secrets, hashlib, base64
   v = secrets.token_urlsafe(64)
   c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
   print("verifier =", v); print("challenge =", c)
   ```
3. Open
   `/oauth2/authorize?response_type=code&client_id=...&redirect_uri=http://localhost:9000/cb&scope=read&state=xyz&code_challenge=<c>&code_challenge_method=S256`
   in a browser. Approve.
4. Copy the `code` from the redirected URL. POST to `/oauth2/token`:
   ```
   grant_type=authorization_code&code=...&redirect_uri=http://localhost:9000/cb
   &client_id=...&client_secret=...&code_verifier=<v>
   ```
   Receive `access_token` + `refresh_token`.
5. Call `/oauth2/me` with `Authorization: Bearer <access_token>`.
   Confirm `"via":"oauth2"`.
6. Replay the same code. Observe `400 invalid code` (it's marked
   `used`).
7. Repeat the exchange with a *wrong* `code_verifier`. Observe
   `400 pkce failure`.
8. Use the refresh token to mint a new access token via
   `grant_type=refresh_token`. Try the *old* refresh token again — it's
   revoked.
