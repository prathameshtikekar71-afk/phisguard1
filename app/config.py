from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "SENTRIX AI Backend"
    environment: str = "development"
    allowed_origins: str = "http://localhost:3000,http://localhost:5173"
    google_web_risk_api_key: str | None = None
    virustotal_api_key: str | None = None
    request_timeout_seconds: float = 8.0
    database_path: str = "sentrix.db"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def origins(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


settings = Settings()

