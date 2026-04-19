# 15 — OAuth 2.0 Resource Owner Password Credentials Grant (deprecated)

## 1. Problem it solves

The Resource Owner Password Credentials (ROPC) grant lets the client
collect the user's username and password directly and exchange them at
the AS for tokens. It exists in RFC 6749 §4.3 as a *migration* path:
"you have a legacy app that already prompts for the user's password —
use this so you can issue OAuth tokens instead of cookies, without
rewriting the UX yet."

It is **deprecated in OAuth 2.1** and you should treat it as legacy-only.

## 2. Mental model in 60 seconds

```
User -> Client (gives username + password)

Client -> AS:
  POST /token
    grant_type=password
    username=<u>
    password=<p>
    client_id=<id>
    client_secret=<secret>   (confidential clients only)
    scope=...

AS verifies user creds, issues:
  { access_token, refresh_token, expires_in, scope, token_type:"Bearer" }
```

Note what's missing: there is no `/authorize`. There is no browser. The
user never sees the AS's login page. The client *is* the login page. The
client therefore *sees the user's password*, which defeats OAuth's
founding purpose.

## 3. History

- **RFC 6749 §4.3 (2012)** included ROPC explicitly as a "transitional"
  grant.
- The OAuth WG warned against it from day one — see the §4.3 security
  considerations.
- **OAuth 2.0 Security BCP (RFC 8252 / draft-ietf-oauth-security-topics)**
  recommended against it.
- **OAuth 2.1 (2026 draft)** removes it entirely.

The reason it survived as long as it did: SaaS migrations. A vendor
ships an OAuth-aware client SDK to enterprise customers who still have
LDAP/HTML-form login pages everywhere. ROPC let the new SDK get tokens
without forcing every customer to redesign their login flow first.

## 4. How it works — first principles

1. **User hands credentials to the client.** The client now holds them
   in memory (and very often in logs, crash dumps, screenshots, …).
2. **Client POSTs `/token`** with `grant_type=password`,
   `username`, `password`, and the client's own credentials.
3. **AS authenticates the user** (typically by looking up the user and
   running `verify_password(password, user.hashed_password)`).
4. **AS issues tokens** identical to what the Authorization Code grant
   would issue — same access token shape, same refresh token shape, same
   `/me` semantics downstream.

Step 1 is the disqualifying step. Once the client has seen the password,
the AS has no way to enforce *anything* about how the client treats it.
The client could store it. Could log it. Could send it to a dozen other
services. The trust model OAuth was invented to enable — "user
authenticates to AS only, client never sees the password" — is broken at
step 1.

## 5. Code walkthrough

See [`app/auth/oauth2_provider.py`](../app/auth/oauth2_provider.py) and
[`app/routes/oauth2_provider.py`](../app/routes/oauth2_provider.py).

- The `/token` `password` branch is intentionally short:
  ```python
  user = await db.scalar(select(User).where(User.username == username))
  if not user or not user.hashed_password or not verify_password(password, user.hashed_password):
      raise HTTPException(400, "invalid_grant")
  return await issue_tokens(db, client_id, user.id, scope or "")
  ```
- It reuses `issue_tokens`, so the resulting tokens are
  indistinguishable downstream from Authorization Code tokens — that is
  the (unfortunate) point of ROPC: a drop-in for the back-end shape
  even though the front-end ceremony is wrong.
- The route-level docstring marks the grant deprecated. Real providers
  should additionally log every ROPC call with elevated severity for
  audit.

## 6. Drawbacks and attack surface

- **Client sees the password.** This is *the* drawback. Every other item
  is a corollary.
- **No MFA path.** The AS has no place to inject a second factor — the
  conversation is purely server-to-server with a username/password pair.
- **No federated identity.** If the user logs in via Google at the AS,
  ROPC has no path to capture that.
- **Bad audit trail.** "Who entered the password" is "the client said
  so." There's no AS-rendered consent page, no session cookie, nothing
  the AS can attach to a real human action.
- **Phishing surface multiplies.** Every client that supports ROPC is
  another login UI users learn to trust. The whole point of OAuth is to
  centralize the login UI to one trusted origin.
- **Refresh tokens magnify the leak.** A leaked password yields a
  refresh token, which can keep minting access tokens long after the
  password is changed (unless the AS remembers to revoke).
- **Captcha and rate-limit bypass.** AS-side anti-abuse measures
  (captcha, device fingerprinting, anomaly detection) are inert because
  the conversation never goes through the AS UI.

## 7. What came next

- **Authorization Code + PKCE** is the answer for any user-facing
  client, including native apps and SPAs.
- **Device Authorization Grant (RFC 8628)** for inputs-constrained
  clients (TVs, CLI tools): the device shows a code; the user types it
  on a separate device's browser.
- **OAuth 2.1** drops ROPC entirely. New providers should not implement
  it.
- For genuine "I have an existing username/password user store and want
  OAuth on top": stand up a hosted login UI on the AS and redirect to it
  via Authorization Code. It is less painful than it looks, and it lets
  you add MFA later without touching every client.

## 8. When would you use it in 2026?

You shouldn't. The only honest case is a one-time legacy migration
window where the new OAuth path has to coexist with the old form-login
path. Plan to delete the ROPC route the moment the migration is done.

The lab implements it solely so you can compare the wire shape against
Authorization Code and feel why the OAuth WG removed it.

## 9. Exercises

1. Sign up a user via `POST /signup` (sets a `hashed_password`).
2. Register a confidential client allowing `password`:
   ```
   POST /oauth2/clients
   {"name":"legacy","redirect_uris":[],
    "allowed_grant_types":["password","refresh_token"],
    "allowed_scopes":["read"],"is_confidential":true}
   ```
3. POST `/oauth2/token` with
   `grant_type=password&client_id=...&client_secret=...&username=...&password=...&scope=read`.
   Receive tokens.
4. Call `/oauth2/me` with the access token. Confirm
   `{"via":"oauth2","user_id":...}` — note the *AS cannot tell* whether
   you got here via ROPC or via Authorization Code. That is the bug.
5. Compare with the Authorization Code flow ([13](13_oauth2_authcode_pkce.md)).
   Notice the AS never showed a consent screen here — the client decided
   for the user.
6. Try `grant_type=password` with a wrong password. Observe
   `400 invalid_grant`.
