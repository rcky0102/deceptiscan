import os
import secrets
import warnings
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

_INSTANCE_DIR = Path(__file__).resolve().parent / "instance"
_SECRET_FILE = _INSTANCE_DIR / "secret_key"


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def is_production() -> bool:
    return os.getenv("APP_ENV", "development").strip().lower() in {
        "production",
        "prod",
    }


def _load_or_create_secret_key() -> str:
    """Return SECRET_KEY, refusing to guess one in production.

    In development a random key is generated once and cached in the
    git-ignored ``instance`` directory so sessions survive restarts and the
    debug reloader.
    """
    secret = os.getenv("SECRET_KEY")
    if secret:
        return secret

    if is_production():
        raise RuntimeError(
            "SECRET_KEY must be set when APP_ENV=production. "
            "Generate one with: python -c \"import secrets; "
            'print(secrets.token_hex(32))"'
        )

    try:
        if _SECRET_FILE.exists():
            cached = _SECRET_FILE.read_text(encoding="utf-8").strip()
            if cached:
                return cached

        _INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
        generated = secrets.token_hex(32)
        _SECRET_FILE.write_text(generated, encoding="utf-8")
        try:
            os.chmod(_SECRET_FILE, 0o600)
        except OSError:
            pass
        else:
            warnings.warn(
                "SECRET_KEY was not set; generated a development key in "
                "instance/secret_key. Set SECRET_KEY before deploying.",
                RuntimeWarning,
                stacklevel=2,
            )
        return generated
    except OSError:
        warnings.warn(
            "SECRET_KEY is not set and instance/secret_key could not be "
            "written; using an ephemeral key. Sessions will reset on restart.",
            RuntimeWarning,
            stacklevel=2,
        )
        return secrets.token_hex(32)


class Config:
    """Base configuration for DeceptiScan."""

    APP_NAME = "DeceptiScan"
    SECRET_KEY = _load_or_create_secret_key()
    MAX_CONTENT_LENGTH = 12 * 1024 * 1024
    SESSION_COOKIE_NAME = "deceptiscan_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool(
        "SESSION_COOKIE_SECURE", is_production()
    )
    SESSION_REFRESH_EACH_REQUEST = True
    PREFERRED_URL_SCHEME = "https" if is_production() else "http"
    FORCE_HTTPS = _env_bool("FORCE_HTTPS", is_production())
    TRUST_PROXY = _env_bool("TRUST_PROXY", False)
    RATE_LIMIT_ENABLED = _env_bool("RATE_LIMIT_ENABLED", True)
