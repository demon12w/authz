# 01 — Basic Auth

## 1. Problem it solves

"How do I attach user credentials to every HTTP request in a way that both
sides can agree on?" — the simplest possible answer, standardized in 1999
(RFC 2617) and cleaned up in 2015 (RFC 7617).

## 2. Mental model in 60 seconds

```
Client -> Server:   GET /basic/whoami
Server -> Client:   401 Unauthorized
                    WWW-Authenticate: Basic realm="narrate-auth-lab"
Client -> Server:   GET /basic/whoami
                    Authorization: Basic base64("alice:hunter2")
Server -> Client:   200 OK {"id":1,"username":"alice","via":"basic"}
```

## 3. History

- **RFC 2617 (1999)** — introduced alongside Digest, MD5-based.
- **RFC 7617 (2015)** — rewrote Basic in isolation (Digest got RFC 7616),
  added explicit `charset="UTF-8"` support.
- Predecessor: there wasn't really one — before Basic, HTTP had no standard
  way to attach creds. People rolled their own (session cookies after a POST
  to `/login`, query-string passwords, etc.).
- The weakness Basic accepts: creds are on the wire every single request,
  base64-encoded. TLS is mandatory in anything resembling production.

## 4. How it works — first principles

1. Client: concatenate `username + ":" + password`, UTF-8 encode, base64.
2. Client: prepend `Basic `. Put the whole thing in `Authorization`.
3. Server: strip `Basic `, base64-decode, split on first `:`.
4. Server: look up the user, compare the password via bcrypt (or argon2).
5. On mismatch / missing header: `401 Unauthorized` **with**
   `WWW-Authenticate: Basic realm="<name>"`. Browsers use the realm to decide
   whether to reuse cached creds across URLs.

Wire format:

```
Authorization: Basic YWxpY2U6aHVudGVyMg==
                     └── base64("alice:hunter2") ──┘
```

## 5. Code walkthrough

See [`app/auth/basic.py`](../app/auth/basic.py) and
[`app/routes/basic.py`](../app/routes/basic.py).

- `require_basic_user` is a FastAPI dependency — any route that adds
  `Depends(require_basic_user)` becomes a Basic-protected endpoint.
- It returns the same `"invalid credentials"` message for both "user doesn't
  exist" and "password wrong" to avoid account enumeration via response body.
- The `WWW-Authenticate` header on the 401 is what makes browsers show a
  native credentials prompt. Omit it and the browser just renders the error.

## 6. Drawbacks and attack surface

- **Transport:** plaintext (base64 ≠ encryption). Without TLS: trivial
  capture on any shared network.
- **Storage:** use bcrypt/argon2. Basic doesn't force a bad storage choice
  the way Digest does, which is why Basic outlived Digest on the modern web.
- **Replay:** every request re-sends the creds, so the attack surface for
  capture-and-replay equals the surface for capture-and-impersonate.
- **Revocation:** none inherent. Rotate the password to invalidate.
- **CSRF:** when a browser caches Basic creds for a realm, Basic is
  vulnerable to CSRF for any subsequent same-origin request; in practice,
  modern apps don't use Basic for browser auth — they use cookies or bearer
  tokens in `Authorization` headers set by JS.
- **Logging:** the `Authorization` header is often logged by default. Scrub
  it at the reverse proxy / access-log layer.

## 7. What came next

- Digest (RFC 7616) tried to stop the "password on the wire" problem without
  mandating TLS. It failed for other reasons (see next doc), and TLS
  eventually became ubiquitous anyway — closing the gap Digest aimed at.
- Form-based login + session cookies became the browser convention.
- For APIs, bearer tokens (RFC 6750) supplanted Basic — same transport shape
  (`Authorization: <scheme> <value>`), but the token is a revocable,
  scope-limited credential rather than the user's primary password.

## 8. When would you still use it in 2026?

- Internal tooling behind VPN/zero-trust proxy.
- Prometheus scrape endpoints, S3 presigned, Docker registry, etc. (widely
  supported).
- Anything where the client is a script and you want the simplest possible
  credential.

**Never** for browser-facing apps where cookies or bearer tokens are
available.

## 9. Exercises

1. `curl -u alice:wrong http://localhost:8000/basic/whoami` and confirm you
   get `401` with a `WWW-Authenticate` header.
2. Capture the request with Wireshark on HTTP (not HTTPS) and find the
   base64 blob. Decode it. Observe that the password is right there.
3. Write a shell alias: `alias basic='curl -s -u alice:hunter2
   http://localhost:8000/basic/whoami'`. Confirm it returns
   `"via": "basic"`.
