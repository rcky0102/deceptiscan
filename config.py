import os


class Config:
    """Base configuration for DeceptiScan."""

    APP_NAME = "DeceptiScan"
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")
