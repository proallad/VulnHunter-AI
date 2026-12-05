
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """VulnHunter AI application configuration."""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Independent database
    DATABASE_URL: str = "sqlite:///./vulnhunter.db"

    # JWT authentication
    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Frontend CORS configuration
    CORS_ORIGINS: str = (
        "http://localhost:5501,"
        "http://127.0.0.1:5501"
    )


settings = Settings()
