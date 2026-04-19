# 11 — OAuth 1.0a

## 1. Problem it solves

"A user wants to let a third-party app access their resources on our
service, without handing the third-party their password." Pre-OAuth, apps
routinely asked for your Twitter/Flickr password. Predictably, this ended
badly.

## 2. Mental model in 60 seconds

```
1. Consumer -> Provider   POST /request_token   (signed, consumer_secret only)
                  <-       oauth_token + oauth_token_secret

2. User opens     GET /authorize?oauth_token=...
   browser   <-   login + consent form
   submits   ->   POST /authorize  (bind user_id, mint oauth_verifier)
              <-  redirect to consumer_callback?oauth_token=&oauth_verifier=

3. Consumer -> Provider   POST /access_token   (signed, consumer_secret + request_token_secret)
                  <-       access_token + access_token_secret

4. Consumer -> Provider   GET /api/...  Authorization: OAuth ...
                          (signed: consumer_secret + access_token_secret)
```

Every request (including the access_token calls in step 4) is signed with:

```
base_string = METHOD + "&" + pct(url) + "&" + pct(sorted_params)
signing_key = pct(consumer_secret) + "&" + pct(token_secret)
signature   = base64(HMAC-SHA1(signing_key, base_string))
```

## 3. History

- **RFC 5849 (2010)**, based on the Twitter/Flickr/Google 2007 community
  spec. Eran Hammer was a co-author.
- Predecessor: nothing standardized. Every provider had their own
  password-delegation scheme.
- What it fixed: never put the user's password in the consumer's hands.
- What killed it: the signing ceremony was notoriously hard to get right,
  and tooling across languages was inconsistent. A single whitespace in
  the base string = `401 invalid_signature`, with no hint why.

## 4. How it works — first principles

1. **Consumer registration** (out-of-band): provider mints
   `(client_key, client_secret)` for each consumer.
2. **Temporary credentials (request token)**: consumer POSTs to
   `/request_token` signed with `consumer_secret`. Provider returns
   `(oauth_token, oauth_token_secret)` — short-lived (15 min).
3. **User authorization**: consumer redirects the user's browser to
   `/authorize?oauth_token=...`. User logs in and approves. Provider
   binds `user_id` to the request token, mints `oauth_verifier`,
   redirects to consumer's `callback_url?oauth_token=&oauth_verifier=`.
4. **Access token exchange**: consumer POSTs to `/access_token` signed
   with `consumer_secret + request_token_secret`, including
   `oauth_verifier`. Provider issues `(access_token,
   access_token_secret)`.
5. **Every API call**: consumer signs with
   `consumer_secret + access_token_secret`, sends the signed header.

Replay defence: `oauth_nonce` (unique) + `oauth_timestamp` (±10 min).

## 5. Code walkthrough

See [`app/auth/oauth1.py`](../app/auth/oauth1.py) and
[`app/routes/oauth1.py`](../app/routes/oauth1.py).

- `_base_string` implements RFC 5849 §3.4.1: method + pct(canonical_url) +
  pct(sorted_params).
- `_pct` uses the RFC-mandated unreserved set `"-._~"`. Python's
  `urllib.parse.quote` default set is larger — using it would silently
  break signatures against strict clients.
- `_verify_signature` rebuilds the params list from auth header + query
  params + (if `x-www-form-urlencoded`) form params. Mixing these
  correctly is the part most implementations get wrong.
- We share the nonce store via `context="oauth1"` so every signing scheme
  in the lab uses the same replay-prevention primitive.

## 6. Drawbacks and attack surface

- **Signing ceremony complexity.** Every canonicalization detail is a
  footgun.
- **Nonce store required.** Providers had to maintain a nonce DB, same
  as Hawk.
- **No native refresh flow.** Access tokens were usually long-lived.
- **Body signing** via `oauth_body_hash` was an extension, not a core
  feature. Without it, proxies could tamper with bodies.
- **Scope** wasn't first-class; providers cobbled it on ad-hoc.
- **HMAC-SHA1 only** in practice. RSA-SHA1 existed; almost nobody used it.

## 7. What came next

- **OAuth 2.0 (RFC 6749)** kept the delegation flow but punted signing to
  TLS: "bearer tokens are fine as long as the channel is encrypted." This
  made interop dramatically easier at the cost of losing per-request
  tamper resistance.
- **Hawk** salvaged OAuth 1.0's signing part without the delegation
  ceremony.
- **OAuth 2.0 + DPoP** is the modern answer when you want delegation *and*
  per-request proof-of-possession.

## 8. When would you still use it in 2026?

Only if you're integrating with a provider that never migrated (some
niche Twitter-era APIs, LDAP appliances, etc.). Do not design new APIs on
OAuth 1.0.

## 9. Exercises

1. Register a consumer (`POST /oauth1/register-client`).
2. Do the full three-leg flow by hand:
   - `POST /oauth1/request_token` (sign with `consumer_secret`, empty
     token_secret).
   - Open `/oauth1/authorize?oauth_token=...` in a browser, approve.
   - Collect `oauth_verifier` from the redirect.
   - `POST /oauth1/access_token` (sign with
     `consumer_secret + request_token_secret`, include `oauth_verifier`).
3. Call `/oauth1/whoami` with the access-token-signed header. Confirm
   `"via":"oauth1"`.
4. Change one byte of the URL between signing and sending. Observe
   `401 bad signature`. Feel why OAuth 1.0 lost to OAuth 2.0.
