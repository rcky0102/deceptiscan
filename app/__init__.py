from datetime import timedelta
import os

from dotenv import load_dotenv
from flask import Flask

load_dotenv()


def create_app(config_object=None):
    """Application factory for DeceptiScan."""
    app = Flask(__name__)

    app.config.from_mapping(
        APP_NAME="DeceptiScan",
        SECRET_KEY=os.getenv(
            "SECRET_KEY", "dev-secret-key-change-in-production"
        ),
        OAUTH_REDIRECT_URL=os.getenv("OAUTH_REDIRECT_URL"),
        PERMANENT_SESSION_LIFETIME=timedelta(days=30),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    if config_object:
        app.config.from_object(config_object)

    from .routes.address import address_bp
    from .routes.auth import auth_bp
    from .routes.dashboard import dashboard_bp
    from .routes.main import main_bp
    from .routes.profile import profile_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(address_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(profile_bp)

    return app
