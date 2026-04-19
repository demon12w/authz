# 10 — NTLM (educational only)

## 1. Problem it solves

Late-1990s Microsoft networks needed a way to authenticate Windows users
across SMB and HTTP without transmitting the password. NTLM's
challenge/response was the answer. It has since been replaced by Kerberos
inside Active Directory, and by SAML/OIDC on the web, but it still shows
up in legacy enterprise environments.

## 2. Mental model in 60 seconds

```
Client -> Server:  Type 1 (negotiate — flags, workstation, domain)
Server -> Client:  Type 2 (challenge — 8-byte server nonce + target info)
Client -> Server:  Type 3 (authenticate — NTv2 response)

ntlm_hash   = MD4(UTF-16LE(password))
ntlmv2_hash = HMAC-MD5(ntlm_hash, UPPER(username) || domain)  [UTF-16LE]
response    = HMAC-MD5(ntlmv2_hash, server_challenge || client_blob) || client_blob
```

## 3. History

- **LM (Lan Manager):** the original. Broken by design — passwords
  truncated to 14 chars, uppercased, split into two 7-byte halves and
  DES-encrypted independently.
- **NTLMv1:** DES-based response over MD4 hash. Also broken (pass-the-hash,
  credential forwarding).
- **NTLMv2 (current):** HMAC-MD5 construction above, with
  server-provided challenge + client-provided blob.
- **Kerberos** superseded NTLM inside AD domains.
- RFC 4559 (2006) standardized `Authorization: Negotiate` for HTTP, which
  wraps SPNEGO over NTLM/Kerberos.

## 4. How it works — first principles

1. **Type 1 message** announces negotiation (capabilities, workstation).
2. **Type 2 message** carries the server's 8-byte challenge plus target
   info (domain, computer name, DNS info, timestamp).
3. **Type 3 message** carries the computed response.
4. Server recomputes using the user's stored NTLM hash (MD4 of the
   UTF-16LE password — Windows DCs keep this in the SAM/AD).
5. Constant-time compare.

Key detail: the *server's* version of the NTLM hash is the same MD4
described above. Pass-the-hash attacks exploit exactly this: an attacker
who obtains the hash (e.g., from `lsass`) can compute the response
without ever knowing the password.

## 5. Code walkthrough

See [`app/auth/ntlm.py`](../app/auth/ntlm.py) and
[`app/routes/ntlm.py`](../app/routes/ntlm.py).

- `ntlm_hash(password)` = `MD4(password.encode("utf-16le"))`.
- `ntlmv2_hash(user, domain, password)` = HMAC-MD5 of that.
- `compute_nt_proof(nv2h, server_challenge, client_blob)` is the response.
- `/ntlm/demo` POSTs all three inputs and returns every intermediate hash
  so NARRATE can watch each step.

**MD4 availability:** on modern OpenSSL 3+, MD4 is off by default. If
`hashlib.new("md4")` raises, either:

- `pip install pycryptodome` and import `Crypto.Hash.MD4` (our fallback
  path).
- Enable OpenSSL's legacy provider in `openssl.cnf`.

## 6. Drawbacks and attack surface

- **Pass-the-hash:** entire attack category. The hash *is* the credential.
- **Relay attacks:** NTLM authentication can be proxied to a third party.
  SMB/HTTP relays are a staple of internal-network pentests.
- **No forward secrecy.** The session key derivation means past sessions
  can be decrypted if the NTLM hash leaks.
- **No mutual authentication** (NTLMv2 has weak mutual auth; NTLMv1 has
  none).
- **Not web-native.** Bolting NTLM onto HTTP via `Authorization: NTLM
  <b64>` always meant stateful, connection-bound auth — TCP must stay
  open across the three messages.
- **Application servers shouldn't implement it.** IIS / `mod_auth_gssapi`
  terminate NTLM and hand the validated principal to the app. This repo's
  `/ntlm/demo` is a teaching stub, not a deployment path.

## 7. What came next

- **Kerberos** inside AD: mutual auth, ticket-granting tickets, forward
  secrecy. Still the internal default.
- **SAML 2.0** on the web for SSO.
- **OIDC** for modern federated identity.

## 8. When would you still use it in 2026?

Only when forced by legacy on-prem systems. Treat NTLM seen on the wire as
a signal to plan a replacement. Microsoft itself is deprecating NTLM in
favor of Kerberos and cloud-based auth in Windows 11.

## 9. Exercises

1. `POST /ntlm/demo` with `{"username":"alice","domain":"NARRATE",
   "password":"pw"}`. Observe every intermediate hash printed.
2. Compute the same NTLM hash in your own script:
   ```python
   import hashlib
   print(hashlib.new("md4", "pw".encode("utf-16le")).hexdigest())
   ```
   Compare to the `ntlm_hash_hex` the demo returned. They match.
3. Read about mimikatz / pass-the-hash. Internalize why "store the hash"
   is a fundamentally different security posture from "store bcrypt".
4. Look up `lsarelayx` or `ntlmrelayx.py`. Appreciate why NTLM on a
   corporate network is a paid penetration-tester's favorite sight.
