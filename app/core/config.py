"""Application configuration settings."""
import os
from typing import Optional
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Environment
    ENV: str = "development"
    DEBUG: bool = True
    PORT: int = 8888

    # Databricks Configuration
    DATABRICKS_HOST: Optional[str] = None
    DATABRICKS_TOKEN: Optional[str] = None
    DATABRICKS_WAREHOUSE_PATH: Optional[str] = None

    # Databricks OAuth (Service Principal - auto-injected in Databricks Apps)
    DATABRICKS_CLIENT_ID: Optional[str] = None
    DATABRICKS_CLIENT_SECRET: Optional[str] = None

    # LakeBase Configuration
    LAKEBASE_INSTANCE: Optional[str] = None
    LAKEBASE_HOST: Optional[str] = None
    LAKEBASE_USE_OAUTH: bool = False

    # Database URL (fallback for local development)
    DATABASE_URL: Optional[str] = None

    # JWT Configuration
    SECRET_KEY: str = "change-this-secret-key-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    @property
    def has_oauth_credentials(self) -> bool:
        """Check if OAuth credentials are available."""
        return bool(self.DATABRICKS_CLIENT_ID and self.DATABRICKS_CLIENT_SECRET)

    @property
    def has_lakebase_config(self) -> bool:
        """Check if LakeBase configuration is available."""
        return bool(self.LAKEBASE_INSTANCE and self.LAKEBASE_HOST)

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
