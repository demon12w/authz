from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", case_sensitive=False, extra="ignore")

    database_url: str = "postgresql+asyncpg://narrate:narrate@localhost:5432/narrate_auth"
    secret_key: str = "dev-only-change-me-please"
    jwt_algorithm: str = "HS256"
    jwt_access_ttl_seconds: int = 900
    jwt_refresh_ttl_seconds: int = 2_592_000

    rsa_private_key_path: str | None = None
    rsa_public_key_path: str | None = None

    google_client_id: str | None = None
    google_client_secret: str | None = None
    google_redirect_uri: str | None = "http://localhost:8000/oidc/google/callback"

    github_client_id: str | None = None
    github_client_secret: str | None = None
    github_redirect_uri: str | None = "http://localhost:8000/oauth/github/callback"


settings = Settings()
