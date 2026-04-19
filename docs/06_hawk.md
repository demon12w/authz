# 06 — Hawk

## 1. Problem it solves

Give HTTP requests a per-request MAC so a stolen bearer token isn't
instantly replayable — without OAuth 1.0's three-legged delegation ceremony.

## 2. Mental model in 60 seconds

```
Shared secret: (id, key, algorithm)

Client builds:
  payload_hash = base64(SHA-256(body))    (optional)
  normalized   = "hawk.1.header\n" + ts + "\n" + nonce + "\n" +
                 METHOD + "\n" + uri + "\n" + host + "\n" + port + "\n" +
                 payload_hash + "\n" + ext + "\n"
  mac          = base64(HMAC-SHA256(key, normalized))

Client -> Server:
  Authorization: Hawk id="h_1", ts="1712345678", nonce="abc",
                 mac="...", hash="..."

Server: recomputes, constant-time compare, check (nonce, ts) freshness.
```

## 3. History

- Authored by **Eran Hammer**, who co-wrote OAuth 1.0 and famously left the
  OAuth 2.0 working group in 2012 over its "bearer + TLS is fine" direction.
- Hawk = "the signing part of OAuth 1.0, standalone."
- No IETF RFC; the spec lives in the `hawk` GitHub repo.

## 4. How it works — first principles

1. Enrollment: server mints `(id, key)` for the client.
2. Client builds a canonical request string (see above). Order matters:
   every field delimited by exactly one `\n`.
3. Client HMAC-SHA256s the canonical string with `key`, base64s, and sends
   as `mac=` in the `Authorization: Hawk ...` header.
4. Server extracts `id`, looks up `key`, rebuilds the canonical string
   from its own view of the request, recomputes the MAC, constant-time
   compares.
5. Server additionally enforces:
   - `ts` within skew window (default 60s).
   - `(id, nonce, ts)` hasn't been seen before (replay).
6. For requests with bodies, `hash` covers `base64(SHA-256(body))`, so
   a tampered body fails the MAC.

## 5. Code walkthrough

See [`app/auth/hawk.py`](../app/auth/hawk.py) and
[`app/routes/hawk.py`](../app/routes/hawk.py).

- We delegate the canonical-string construction to `mohawk.Receiver`. Hand-
  rolling it would be 80 lines that only teach string concatenation; the
  learning is in reading the library, not rewriting it.
- We pre-check the nonce via `check_and_store_nonce(context="hawk", ...)`
  because mohawk's `seen_nonce` is synchronous and our nonce store is
  async. Pre-checking means Hawk's replay protection shares the same
  `used_nonces` table that Digest, OAuth 1.0 and ASAP use.

## 6. Drawbacks and attack surface

- **Server must store the raw shared secret** — any HMAC scheme does. One
  DB leak = all keys must rotate.
- **Clock skew:** clients and servers need to be within 60s. Mobile clients
  with bad clocks will fail; the spec's `ts_skew_sec` param exists for this.
- **Nonce store:** you need one. Redis is the usual choice. Hawk doesn't
  work "statelessly" — in exchange for replay resistance.
- **Canonical-string bugs:** one wrong byte (trailing newline, port
  inclusion for default ports, lowercase host) = signature mismatch. The
  error message is always "bad mac" which is maddening to debug.
- **No widely-known language parity:** mohawk (Python), hawk-js (JS),
  `hawk` gem (Ruby). Non-core platforms may have to reimplement.

## 7. What came next

- **AWS SigV4** is the most successful descendant. Same idea, different
  canonical format, derived keys for blast-radius control.
- **Akamai EdgeGrid** is in the same family.
- **OAuth 2.0 DPoP (RFC 9449)** brings holder-of-key proof back to bearer
  tokens without mandating per-request signing of the body.

## 8. When would you still use it in 2026?

If you're designing a new signed-request protocol today, you're likely to
pick SigV4 (more mature tooling) or JWT-based DPoP. Hawk's niche is
legacy Mozilla services and a few Node-heavy codebases.

## 9. Exercises

1. Enroll (`POST /hawk/enroll`) then sign a request with `mohawk.Sender`:
   ```python
   from mohawk import Sender
   s = Sender({'id': 'hawk_...','key': '...','algorithm':'sha256'},
              'http://localhost:8000/hawk/whoami', 'GET', content='', content_type='')
   print(s.request_header)
   ```
   Send it as `Authorization:` and observe `200 {"via":"hawk"}`.
2. Replay the same signed header a second time. Observe `401 replay
   detected`.
3. Change one character of the URL before signing. Observe `401 hawk fail`.
4. Put the server and client clocks 2 minutes apart (via `faketime` or
   rewrite your `ts`). Observe the skew rejection.
