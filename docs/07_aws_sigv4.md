# 07 — AWS Signature V4

## 1. Problem it solves

Every API call to AWS needs to be authenticated. AWS built SigV4 to:

- Sign every request (no bearer to steal).
- Bind the signature to time, region, and service (limit blast radius).
- Work from any edge location without a central nonce store.
- Include the request body, so proxies can't tamper without breaking the
  signature.

## 2. Mental model in 60 seconds

```
kDate    = HMAC("AWS4" + secret, date)
kRegion  = HMAC(kDate, region)
kService = HMAC(kRegion, service)
kSigning = HMAC(kService, "aws4_request")

CanonicalRequest = METHOD\nURI\nQUERY\nHEADERS\nSIGNED_HEADERS\nHEX(SHA256(body))
StringToSign     = "AWS4-HMAC-SHA256\n" + AMZ_DATE + "\n" + SCOPE + "\n" + HEX(SHA256(CanonicalRequest))
Signature        = HEX(HMAC(kSigning, StringToSign))

Authorization: AWS4-HMAC-SHA256 Credential=AK.../date/region/service/aws4_request,
               SignedHeaders=host;x-amz-date, Signature=<hex>
```

## 3. History

- AWS introduced SigV1 with S3 (2006-ish), iterated through V2, landed on
  V4 around 2013.
- Spec: https://docs.aws.amazon.com/general/latest/gr/sigv4_signing.html
- Every AWS SDK computes SigV4 automatically; you rarely see it by hand.

## 4. How it works — first principles

1. Derive signing key four HMACs deep: `kSecret → kDate → kRegion →
   kService → kSigning`. Each layer narrows blast radius. A compromised
   `kDate` works for one day only. A compromised `kService` works only for
   that one service.
2. Canonicalize the request:
   - Uppercase HTTP method.
   - URI-encode path components (except `/`).
   - Query string: URL-decode, split on `&`, URL-encode values with a
     specific unreserved set, sort pairs.
   - Headers: lowercase names, trim values, sort alphabetically, join with
     `\n` and trailing `\n`.
   - Signed-headers list: lowercase names, sort, `;`-join.
   - Payload hash: hex(SHA-256(body)).
3. Build StringToSign: algorithm / date / scope / hex(SHA-256(canonical
   request)).
4. Sign: hex(HMAC(kSigning, StringToSign)).
5. Assemble `Authorization` header.
6. Server re-derives `kSigning` (it knows the secret, date, region, service
   from the `Credential` scope), rebuilds the canonical string from its
   view of the request, and compares.

Clock skew window is typically 5 minutes, enforced via `x-amz-date`.

## 5. Code walkthrough

See [`app/auth/aws_sigv4.py`](../app/auth/aws_sigv4.py) and
[`app/routes/aws_sigv4.py`](../app/routes/aws_sigv4.py).

- `_signing_key` implements the four-step HMAC chain literally. Read top to
  bottom and the layered isolation becomes obvious.
- `_canonical_query` does the percent-encode-then-sort dance — getting
  this wrong is the single most common signing bug.
- We verify against service `narrate` in region `us-east-1`. Point a real
  `botocore.auth.SigV4Auth` at those values and it signs correctly.

## 6. Drawbacks and attack surface

- **Server needs the raw secret.** Inherent to HMAC.
- **Clock skew:** 5-minute window. Laptops with bad clocks break.
- **Canonicalization bugs:** one whitespace mismatch breaks everything.
  Use the SDK.
- **Scope errors:** wrong region/service in the `Credential` silently
  fails with `bad signature`. AWS has a dedicated error code
  (`SignatureDoesNotMatch`) and docs for every variant.
- **Pre-signed URLs** shift the signature into query string and have a
  different canonicalization. Same idea, easier to leak via logs.
- **Unsigned headers** aren't covered by the signature — proxies can add
  headers freely. Always include `host` in `SignedHeaders`.

## 7. What came next

- **SigV4A** (asymmetric variant) for signing requests from multiple
  regions with one identity.
- **Workload identity** / **IAM Roles for Anything** push toward short-
  lived STS credentials signed once then used as bearer, so you don't
  carry long-lived IAM secrets on the host.

## 8. When would you still use it in 2026?

If you're calling AWS, always. If you're building a "SigV4-compatible"
surface for a non-AWS service (e.g., MinIO, Cloudflare R2 does S3-compat),
yes. Otherwise, prefer JWT + DPoP for signing — better tooling.

## 9. Exercises

1. `POST /aws-sigv4/enroll` to mint AK/SK. Use them with botocore:

   ```python
   import botocore.session, botocore.auth, botocore.awsrequest
   req = botocore.awsrequest.AWSRequest(method='GET',
       url='http://localhost:8000/aws-sigv4/whoami')
   creds = botocore.session.get_session().create_client(
       'sts', aws_access_key_id=AK, aws_secret_access_key=SK,
       region_name='us-east-1')._get_credentials()
   botocore.auth.SigV4Auth(creds, 'narrate', 'us-east-1').add_auth(req)
   import httpx; print(httpx.get(req.url, headers=dict(req.headers)).json())
   ```

2. Change `SERVICE = "narrate"` to `"other"` on the server. Retry. Observe
   `401 wrong scope`.
3. Fiddle `x-amz-date` to be 10 minutes in the past. Observe
   `401 timestamp skew`.
4. Don't sign the `host` header (drop it from `SignedHeaders`). Send an
   extra `X-Forwarded-Host` via curl. Nothing's protected against
   tampering there — the signature doesn't cover it.
