# 00 — Taxonomy

The reference poster most people learn from groups auth methods by *label*:
"Authentication Methods" / "Authorization Frameworks" / "Vendor-Specific."
That grouping is convenient for a product page, but it hides the underlying
mechanical families. Two methods with wildly different labels ("AWS SigV4" and
"Hawk") are actually the same idea; two that look identical on the wire
("Bearer opaque" and "Bearer JWT") differ only in how the server *validates*.

This doc regroups everything by how it actually works.

## 1. Mechanical families

| Family | Mechanism | Members in this lab |
|---|---|---|
| HTTP challenge/response | Server sends `WWW-Authenticate`, client retries with creds | Basic, Digest, NTLM |
| Tokens you carry | Client sends an opaque or structured string; server validates | Bearer (opaque), Bearer (JWT), API Key |
| Request signing (HMAC over canonical request) | Client proves possession of a shared secret by signing a normalized representation of the request | Hawk, AWS SigV4, Akamai EdgeGrid |
| Request signing (asymmetric JWT) | Service-to-service JWT with a `kid` → public-key lookup | Atlassian ASAP |
| Delegated authorization | Three-party dance where a user grants a client access to their resources on a provider | OAuth 1.0a, OAuth 2.0 |
| Federated identity on OAuth 2.0 | OAuth 2.0 + an ID token (OIDC) or + a profile-fetch convention | OpenID Connect (Google), GitHub |

## 2. One diagram for everything

```
                     Who's authenticating whom?
                              |
            ,-----------------+-----------------,
            |                 |                 |
         A user            A service         A specific
       with password     with a key         request
            |                 |                 |
   ,--------+-----,       ,---+---,        ,----+-----,
   |              |       |       |        |          |
 Basic         Form/    API key  OAuth2  Hawk       AWS
 Digest       Session           client_  ASAP     SigV4
 NTLM(AD)     cookies           creds            EdgeGrid

                     On whose behalf?
                              |
                         (delegated)
                              |
                  ,-----------+-----------,
                  |                       |
              OAuth 1.0a              OAuth 2.0
              (signed)                (bearer + TLS)
                                          |
                                   +------+------+
                                   |             |
                              plain OAuth2    OIDC
                              (GitHub)     (Google)
```

## 3. Three corrections the reference poster gets wrong

### 3.1 JWT Bearer is not a separate method from Bearer Token

Both ride on `Authorization: Bearer <opaque-string>`. The *transport* is
identical. The only difference is whether the server validates by DB lookup
(opaque) or by cryptographic signature (JWT). Calling them separate auth
methods is like calling "password stored as bcrypt" and "password stored as
argon2" different auth methods — it's the storage/verification strategy that
differs, not the method.

### 3.2 OAuth 2.0 ≠ authentication

OAuth 2.0 answers "is this client allowed to call this API on behalf of this
user?" It does *not* say who the user is. To know the user's identity you
need OpenID Connect (OIDC) — OAuth 2.0 + a signed `id_token`.

Google login uses OIDC. GitHub login uses plain OAuth 2.0 + a follow-up
`GET /user` call. GitHub's approach works, but it's a convention, not a
standard — the access token proves "someone completed the OAuth dance at
GitHub," and you trust GitHub's `/user` endpoint to tell you *who* that was.

### 3.3 NTLM in a FastAPI app is not production

NTLM is terminated at IIS, or at nginx with a dedicated module that talks to
Active Directory. Python-level NTLM is an educational exercise — useful for
seeing the handshake math, not for deployment. See `docs/10_ntlm.md`.

## 4. Why this taxonomy matters for NARRATE

If you internalize the mechanism families, you can predict how a method you've
never seen will behave:

* "It's HMAC-over-canonical-request" → the server must store the raw secret;
  the client needs a precise string-concatenation recipe; replay is prevented
  with a timestamp or a nonce store.
* "It's an opaque bearer" → DB lookup on every request; revocation is a row
  update; rotation is easy.
* "It's a signed JWT" → no DB on the hot path; revocation is hard; key
  rotation is a real operational concern.
* "It's a three-leg delegation" → there's a user-in-the-middle redirect, a
  state/nonce anti-CSRF parameter, and the final access token represents
  delegated scope, not direct password-equivalence.

## 5. When to use what in 2026

- First-party web login: OAuth 2.0 **Authorization Code with PKCE** via your
  own Authorization Server; issue a short-lived access JWT and a refresh token.
- First-party API from the same org: short-lived JWT bearer, same AS.
- First-party service-to-service inside your mesh: **mTLS** if you can,
  ASAP-style asymmetric JWT if you can't.
- Third-party service integrations with a customer: **API key (id + secret)**
  per integration; sha256 at rest; per-scope.
- Third-party social login: **OIDC**. Prefer OIDC providers (Google, Microsoft,
  Apple) over plain OAuth2 providers (GitHub, Twitter) where you have a choice.
- Anything that says "we use NTLM" or "we use Digest": escalate — either put
  it behind a reverse proxy that terminates the scheme and issues bearer
  tokens for your app, or rebuild.

## 6. Reading order for the rest of this folder

1. Start with `01_basic.md` → it's the simplest and establishes the
   challenge/response pattern.
2. `02_digest.md` → introduces nonces; important for every signing scheme that
   follows.
3. `03_bearer_opaque.md` and `04_bearer_jwt.md` together — these are the two
   validation strategies for the same transport.
4. `05_api_key.md` → special case of bearer tailored to service integrations.
5. `06_hawk.md` → the cleanest HMAC-over-canonical-request scheme. Read this
   before SigV4 and EdgeGrid.
6. `07_aws_sigv4.md`, `08_akamai_edgegrid.md` → more elaborate variants.
7. `09_atlassian_asap.md` → asymmetric sibling.
8. `10_ntlm.md` → historical.
9. `11_oauth1.md`, `12_oauth2_overview.md` → delegation.
10. `13_oauth2_authcode_pkce.md` through `17_oauth2_github.md` → modern
    delegation variants + federated identity.
