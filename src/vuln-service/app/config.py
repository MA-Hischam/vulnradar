import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("DATABASE_URL", "postgresql://vulnradar:vulnradar@localhost:5432/vulnradar")
    nvd_api_key: str = os.getenv("NVD_API_KEY", "")
    internal_token: str = os.getenv("INTERNAL_TOKEN", "change-me-internal")
    sync_hour: int = int(os.getenv("SYNC_HOUR", "2"))
    sync_on_startup: bool = os.getenv("SYNC_ON_STARTUP", "true").lower() == "true"


settings = Settings()
