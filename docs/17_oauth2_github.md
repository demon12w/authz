# 17 — GitHub OAuth 2.0 (login without OIDC)

## 1. Problem it solves

"Sign in with GitHub" — but GitHub does **not** issue an `id_token`.
GitHub never adopted OIDC. Instead, the convention is:

1. Run a normal OAuth 2.0 Authorization Code flow.
2. Use the resulting access token to call `GET /user` (and
   `/user/emails`).
3. Trust the response because GitHub gave us the token, and only the
   real user could have completed the consent step.

It works. It's pervasive. But mechanically, it's "OAuth 2.0 (an
authorization protocol) repurposed for authentication" — the exact
overload the OIDC specs were written to fix.

## 2. Mental model in 60 seconds

```
Client                                GitHub
------                                ------
1. Browser -> github.com/login/oauth/authorize?
       client_id=...
       &redirect_uri=...
       &scope=read:user user:email
       &state=<csrf>

       <-> User logs in + consents

2. Browser <- 302 redirect_uri?code=...&state=...

3. Client -> POST github.com/login/oauth/access_token
       Accept: application/json
       client_id=...&client_secret=...&code=...&redirect_uri=...

   GitHub -> { access_token, token_type:"bearer", scope }
   (no refresh_token, no id_token)

4. Client -> GET api.github.com/user
       Authorization: Bearer <access_token>
   GitHub -> { id, login, name, email, avatar_url, ... }

5. (If email is null) GET api.github.com/user/emails
   Pick the primary + verified address.
```

The trust chain for "this is user X" is: TLS → GitHub's token endpoint
→ GitHub's user endpoint. There is no signed identity claim anywhere.
Compromise the TLS path or the user-endpoint response and your identity
assertion is forged.

## 3. History

- **GitHub's OAuth was launched in 2010** alongside the Apps platform.
- It predated OIDC's 2014 release. By the time OIDC was viable, GitHub
  had a giant integrator ecosystem on plain OAuth and the cost-benefit
  of changing was upside-down.
- GitHub Apps (2017) introduced installation tokens, JWT-signed app
  credentials, and finer-grained scopes — but the user-login flow on
  top stayed plain OAuth.
- PKCE for the authorize endpoint became supported on GitHub for some
  client types but is not required for the classic web app flow we use
  here.

## 4. How it works — first principles

1. **App registration.** Register an "OAuth App" (or "GitHub App") in
   developer settings. Receive `(client_id, client_secret)`. Pin a
   redirect URI.
2. **State generation.** The client generates a random `state` and
   stashes it server-side. State is the only CSRF defence — without it,
   an attacker can complete a flow that ends in the victim's session.
3. **Authorize redirect.** Browser hits
   `github.com/login/oauth/authorize?...`. GitHub authenticates the
   user (with its own session cookie if the user is already logged in,
   otherwise via username/password + 2FA) and shows a consent screen.
4. **Code redemption.** Server-side POST to
   `github.com/login/oauth/access_token` with `Accept:
   application/json`. Without the `Accept` header, GitHub returns
   form-encoded — easy to miss in logs, easy to mis-parse. Always set
   it.
5. **Profile fetch.** `GET api.github.com/user` with the bearer token.
   The `id` is GitHub's stable user identifier — federate on it, not on
   `login` (users can change their `login`).
6. **Email fallback.** Many users have set their email to private. The
   `/user` response then has `email: null`. Call
   `/user/emails` and pick the entry where `primary == true && verified
   == true`. If none exists, decide policy: refuse, ask for email at
   signup, or use the GitHub no-reply address.
7. **Account linking.** Same `(provider, provider_user_id)` pattern as
   Google — `provider="github"`, `provider_user_id=str(profile["id"])`.
   Match-or-create the local user.

## 5. Code walkthrough

See [`app/auth/oauth2_github.py`](../app/auth/oauth2_github.py) and
[`app/routes/oauth2_github.py`](../app/routes/oauth2_github.py).

- `build_authz_url` requests `read:user user:email` — the minimum to
  pull profile + email. Don't ask for `repo` or `admin:org` unless your
  app actually needs them; users notice scope creep on the consent
  screen.
- `exchange_code` sets `Accept: application/json` and double-checks the
  response contains `access_token` (GitHub returns 200 with an `error`
  body on most failure modes — a hard 200/400 split is not safe).
- `fetch_profile` falls back to `/user/emails` only when `email` is
  null, which avoids spending a roundtrip per login on accounts that
  expose their email.
- The route's account-linking block prefers the federation row over an
  email match. That ordering matters: a user who deliberately has
  separate GitHub and local accounts under the same email shouldn't be
  silently merged the second time around.
- `_pending` is the same teaching shortcut as the Google route. Same
  fix: signed cookie or DB-backed state table.

## 6. Drawbacks and attack surface

- **No signed identity claim.** Everything depends on TLS to GitHub
  staying intact and GitHub's `/user` endpoint not being compromised.
  An OIDC client validates a signed JWT directly and is proof against
  upstream-network compromise; GitHub's flow is not.
- **Email is mutable / unverifiable from claims.** You can't trust the
  email from `/user` is verified — you must explicitly check
  `/user/emails`. Several real CVEs have used this gap: an attacker
  changes their unverified email to the victim's address, then logs in
  via GitHub on a third party that does email-only matching.
- **No PKCE on classic web flow.** Without PKCE you rely on
  `client_secret` being secret. Don't ship the secret to the browser or
  a mobile binary.
- **State CSRF.** Same as every OAuth flow — `state` is your only
  CSRF defence. Generate, stash, verify on callback.
- **Token scope confusion.** GitHub access tokens are sometimes much
  more powerful than "log in" — if you ask for `repo`, you can read
  every private repo the user can. Be deliberate about scopes.
- **No standardized logout.** Revoking your app's access requires the
  user visiting GitHub's "Authorized OAuth Apps" page. There is no
  RP-initiated logout.
- **`/user/emails` rate limits.** GitHub rate-limits unauthenticated
  endpoints aggressively; even authenticated `/user/emails` has limits.
  Don't hammer it on every request — fetch once at login and persist.

## 7. What came next

- **GitHub Apps.** Replaces "OAuth Apps" for most integrations.
  Installation-scoped tokens, finer scopes, JWT-signed app
  authentication. Still not OIDC for end-user login, but better
  primitives for service auth.
- **GitHub OIDC for Actions** (2021). When CI workflows need to
  authenticate to AWS / GCP, GitHub Actions issues a short-lived OIDC
  id_token to the workflow which the cloud trusts via federation. That
  *is* OIDC — just not for end-user login.
- **Sign in with Apple, Sign in with Microsoft, Sign in with Google** —
  all OIDC. GitHub remains the prominent counterexample.

If you're designing a new "Sign in with X" provider in 2026: ship OIDC.
GitHub gets away with not doing so because it's GitHub. Your new
provider doesn't have that brand-trust budget.

## 8. When would you use it in 2026?

When the user wants to log in with their GitHub account. Same way you'd
use any third-party login: it lets you skip building password storage,
MFA, and account recovery for that user.

But know what you're getting:

- For *authentication*: the trust is "GitHub said so." That's good
  enough for most consumer products and developer tools.
- For *high-assurance* auth (banking, healthcare): GitHub OAuth is not
  appropriate. Use OIDC providers that publish JWKS and id_tokens.

## 9. Exercises

1. Register an OAuth App at https://github.com/settings/developers
   with `redirect_uri=http://localhost:8000/oauth/github/callback`. Set
   env:
   ```
   GITHUB_CLIENT_ID=...
   GITHUB_CLIENT_SECRET=...
   GITHUB_REDIRECT_URI=http://localhost:8000/oauth/github/callback
   ```
2. Open `/oauth/github/login` in a browser. Approve.
3. Inspect the callback JSON. Notice the absence of `id_token` /
   `id_claims` compared to the Google callback ([16](16_oidc_google.md)).
   That's the structural difference between OIDC and plain OAuth.
4. In the GitHub UI, set your email to private. Re-run the flow.
   Observe that the route still resolves your email by hitting
   `/user/emails`. Read the implementation in
   [`app/auth/oauth2_github.py`](../app/auth/oauth2_github.py) to see
   how.
5. Compare the trust model side-by-side with Google: Google's claims
   are *cryptographically* signed; GitHub's profile is *transport*
   trusted. Write down which one you'd accept for "lock the user out
   of an account if they log in from a new device" and why.
6. Replace `_pending` with a DB-backed state table (same as exercise 6
   in the Google doc). Multi-worker production needs it.
