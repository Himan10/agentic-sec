"""Application configuration."""
from pathlib import Path
from typing import Optional
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings."""
    
    # Application
    APP_NAME: str = "Angetic.sec"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = True
    
    # Paths
    BASE_DIR: Path = Path(__file__).parent.parent.parent
    RULES_DIR: Path = BASE_DIR / "rules" / "detection-rules"
    DATABASE_PATH: Path = BASE_DIR / "data" / "angetic.sec.db"
    
    # Database
    DATABASE_URL: str = f"sqlite:///{DATABASE_PATH}"
    
    # API
    API_V1_PREFIX: str = "/api/v1"
    
    # LLM Configuration
    LLM_ENDPOINT: Optional[str] = None
    LLM_API_KEY: Optional[str] = None
    LLM_MODEL: str = "gemini-1.5-flash"
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()

# Ensure data directory exists
settings.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
