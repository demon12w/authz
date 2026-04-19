# 02 — Digest Auth

## 1. Problem it solves

Basic Auth sends the password in plain base64 on every request. If TLS
weren't ubiquitous, that would be fatal on shared networks. Digest was the
IETF's attempt to solve "send a proof of knowledge of the password without
ever sending the password itself."

## 2. Mental model in 60 seconds

```
Client -> Server:  GET /digest/whoami
Server -> Client:  401 Unauthorized
                   WWW-Authenticate: Digest realm="r", qop="auth",
                                     algorithm=MD5, nonce="N", opaque="O"
Client -> Server:  GET /digest/whoami
                   Authorization: Digest username="alice", realm="r",
                                  nonce="N", uri="/digest/whoami",
                                  qop=auth, nc=00000001, cnonce="C",
                                  response="R", opaque="O"
Server -> Client:  200 OK {"via":"digest"}

where  HA1 = MD5("alice:r:password")
       HA2 = MD5("GET:/digest/whoami")
       R   = MD5(HA1 ":" N ":" nc ":" C ":" qop ":" HA2)
```

## 3. History

- **RFC 2069 (1997)** — Digest v1: MD5, no `qop`.
- **RFC 2617 (1999)** — added `qop=auth` and `qop=auth-int`, `nc`, `cnonce`
  to stop chosen-plaintext / replay.
- **RFC 7616 (2015)** — added SHA-256 and SHA-512/256 algorithm variants,
  plus `userhash` for privacy.
- Predecessor: Basic Auth.
- Weakness it fixed: "password on the wire." The `response` is a nested
  MD5 that's useless for replay once `nonce`/`nc` are consumed.

## 4. How it works — first principles

1. Server issues a challenge: `nonce` (unique), `realm`, `qop=auth`,
   `algorithm=MD5`, `opaque` (state).
2. Client picks its own `cnonce` and a per-request `nc` counter (hex,
   starting `00000001`).
3. Client computes:
   - `HA1 = MD5(username:realm:password)`
   - `HA2 = MD5(method:uri)`
   - `response = MD5(HA1 ":" nonce ":" nc ":" cnonce ":" qop ":" HA2)`
4. Client retries with all those values plus `response`.
5. Server recomputes. To recompute, it must know `HA1` — which is
   `MD5(u:r:p)`. It has `u`, `r` fixed, so it effectively needs the password
   in a form it can feed into MD5. That is the whole problem.
6. Server also enforces: `realm` matches, `nonce` was issued recently, and
   `(nonce, nc)` hasn't been seen before (replay prevention).

## 5. Code walkthrough

See [`app/auth/digest.py`](../app/auth/digest.py) and
[`app/routes/digest.py`](../app/routes/digest.py).

- `_parse_digest_header` is a small hand-rolled parser because the RFC's
  quoted-string rules make the naive `split(",")` wrong when values contain
  commas.
- `_issue_nonce` prepends a Unix timestamp so the server could cheaply
  reject old nonces without a DB hit; we additionally use the nonce store
  via `check_and_store_nonce(..., context="digest")` for belt-and-suspenders
  replay defence.
- `enroll_digest` is a side-door endpoint that populates `User.digest_ha1`.
  It exists specifically to surface the scheme's core problem to NARRATE:
  to support Digest we have to store a password-equivalent.

## 6. Drawbacks and attack surface

- **Storage (the big one):** server needs `HA1 = MD5(u:r:p)`. Either the
  server stores `HA1` directly (which is password-equivalent — break-once,
  replay-anywhere), or the server has the plaintext password around long
  enough to compute `HA1` per request. Both are incompatible with bcrypt /
  argon2 / PBKDF2 password hashing, which is non-negotiable in 2026.
- **MD5:** RFC 7616 added SHA-256, but the installed base is still MD5,
  and even SHA-256 in this shape isn't a modern password KDF.
- **Replay:** mitigated by `nonce`+`nc` if the server actually enforces
  uniqueness. Many implementations don't — another historical footgun.
- **TLS:** Digest was designed for pre-TLS networks. Once TLS is mandatory
  (it is), Digest's "never send the password" benefit disappears — Basic
  over TLS gives the same property.
- **`qop=auth-int`:** signs the body; almost nobody implements it.
- **Proxy auth:** `Proxy-Authenticate`/`Proxy-Authorization` exist as an
  analogue. Same problems.

## 7. What came next

- **Basic over TLS** replaced Digest on the web — simpler, no reversible
  password storage.
- **Bearer tokens (RFC 6750)** replaced Basic-and-Digest for API auth — the
  token is revocable and scope-limited.
- **Signed-request schemes** (Hawk, SigV4) use nonces/timestamps the way
  Digest does, but over a proper HMAC instead of nested MD5s.

## 8. When would you still use it in 2026?

Effectively never. It survives in:

- SIP / VoIP protocols that reused HTTP Digest in RFC 3261.
- Some enterprise appliances with baked-in Digest support.
- Tutorials. Don't.

## 9. Exercises

1. `POST /signup`, then `POST /digest/enroll` with the same password.
   Inspect `users.digest_ha1` in Postgres — that's a password-equivalent
   MD5 sitting in your DB.
2. `curl --digest -u alice:pw http://localhost:8000/digest/whoami` — watch
   the two-request handshake with `-v`.
3. Modify the client to resend the *same* `(nonce, nc)` twice. Second call
   should get a `401 replay detected`.
4. Try the same with `--basic` on the `/basic/whoami` route. Notice Basic
   has no replay protection at all — every request's captured creds work
   forever (until password rotation).
