from fastapi import FastAPI

from app.routes import (
    akamai_edgegrid,
    api_key,
    atlassian_asap,
    aws_sigv4,
    basic,
    bearer_jwt,
    bearer_opaque,
    digest,
    hawk,
    ntlm,
    oauth1,
    oauth2_github,
    oauth2_provider,
    oidc_google,
    signup,
)

app = FastAPI(
    title="NARRATE Auth Lab",
    version="0.1.0",
    description=(
        "Every HTTP authentication and authorization method worth learning, in "
        "one FastAPI app. Each method has a /whoami endpoint that returns a "
        "`via` key naming the path the request traveled."
    ),
)

# Phase 0
app.include_router(signup.router)
# Phase 1
app.include_router(basic.router)
# Phase 2
app.include_router(digest.router)
# Phase 3
app.include_router(bearer_opaque.router)
# Phase 4
app.include_router(bearer_jwt.router)
# Phase 5
app.include_router(api_key.router)
# Phase 6
app.include_router(hawk.router)
# Phase 7
app.include_router(aws_sigv4.router)
# Phase 8
app.include_router(akamai_edgegrid.router)
# Phase 9
app.include_router(atlassian_asap.router)
# Phase 10
app.include_router(ntlm.router)
# Phase 11
app.include_router(oauth1.router)
# Phase 12
app.include_router(oauth2_provider.router)
# Phase 13
app.include_router(oidc_google.router)
# Phase 14
app.include_router(oauth2_github.router)


@app.get("/health", tags=["0-signup"])
async def health() -> dict[str, bool]:
    return {"ok": True}
