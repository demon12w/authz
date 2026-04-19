# 08 — Akamai EdgeGrid

## 1. Problem it solves

Akamai's `{OPEN} APIs` are called by internal customers of Akamai
customers. Akamai needed an auth scheme where *the integrator's* credential
could be scoped to *a specific customer's* resource set — so revoking one
customer's trust for an integrator didn't nuke every customer's integration.

## 2. Mental model in 60 seconds

```
Three creds:  client_token (who's calling), access_token (whose resources),
              client_secret (HMAC key)

signing_key = base64(HMAC-SHA256(client_secret, timestamp))
StringToSign = METHOD\tSCHEME\tHOST\tPATH?QUERY\tCANONICAL_HEADERS\tCONTENT_HASH\tAUTH_DATA_NO_SIG
signature    = base64(HMAC-SHA256(signing_key, StringToSign))

Authorization: EG1-HMAC-SHA256 client_token=...;access_token=...;
               timestamp=20260418T12:34:56+0000;nonce=...;signature=...
```

## 3. History

- Akamai EdgeGrid spec:
  https://techdocs.akamai.com/developer/docs/set-up-authentication-credentials
- Closely related to Hawk and SigV4 — same HMAC-over-canonical-request
  family. Distinct in two ways:
  1. Three credentials (client + access token + client_secret) instead of
     two.
  2. The signing key is derived from the *timestamp* as well as the
     secret, giving 1-second-granularity key isolation.

## 4. How it works — first principles

1. Integrator registers in Akamai's control plane and gets
   `(client_token, client_secret)`.
2. Customer grants the integrator access to their config. Akamai issues
   an `access_token` that binds the integrator's `client_token` to that
   customer's scope.
3. For each request:
   - Build `auth_data` = `EG1-HMAC-SHA256 client_token=...;access_token=...;
     timestamp=...;nonce=...;signature=` (note: signature field empty).
   - Build StringToSign as above.
   - `signing_key = base64(HMAC-SHA256(client_secret, timestamp))`.
   - `signature = base64(HMAC-SHA256(signing_key, StringToSign))`.
   - Fill `signature=...` into the auth header.
4. Server recomputes and constant-time-compares. Rejects timestamps more
   than 30s in either direction.

## 5. Code walkthrough

See [`app/auth/akamai_edgegrid.py`](../app/auth/akamai_edgegrid.py) and
[`app/routes/akamai_edgegrid.py`](../app/routes/akamai_edgegrid.py).

- `_content_hash` only hashes the first 128 KiB of the body (per spec).
  Bodies larger than that are effectively unsigned — a subtle trap.
- Our canonical-headers field is empty; real EdgeGrid clients can specify
  which headers to sign in the integration settings. We omit the machinery
  because the teaching value is in the signing-key-from-timestamp trick.
- `auth_data` ends with `signature=` (empty). Inserting the signature value
  at the end *after* signing is what lets the signature cover the
  non-signature parts of the auth header itself.

## 6. Drawbacks and attack surface

- **30-second skew window.** Tight. Clients behind NAT with slow clocks
  fail.
- **Three credentials.** Revocation matrix: revoking client_secret nukes
  the integrator everywhere. Revoking access_token only nukes one customer.
  Power, at the cost of clarity about *what you just revoked*.
- **Body size cap.** See above.
- **Canonical headers list.** Per-integration config. Easy to forget to
  sign a header your logic depends on.

## 7. What came next

Nothing categorically newer in this family. JWT-based approaches (ASAP,
DPoP) became the industry's next direction.

## 8. When would you still use it in 2026?

Only if you're calling Akamai's APIs. Do not invent a new EdgeGrid-style
scheme for your own service in 2026 — prefer SigV4 for signing ergonomics
or JWT for modernity.

## 9. Exercises

1. Enroll (`POST /edgegrid/enroll`). Sign a request with the
   `edgegrid-python` package against `/edgegrid/whoami`. Watch it succeed.
2. Fiddle the timestamp by ±1 minute. Observe `401 timestamp skew`.
3. Mutate one character of the request URL after signing. Observe
   `401 bad signature`.
4. Compare: in Hawk, the signing key is just the shared secret. In
   EdgeGrid, the signing key is `HMAC(secret, timestamp)`. What attack
   does this defuse that Hawk's scheme doesn't? (Hint: it's about how long
   a single signing key is usable.)
