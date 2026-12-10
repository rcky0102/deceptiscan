from datetime import timedelta
import os

from dotenv import load_dotenv
from flask import Flask, session

load_dotenv()


def create_app(config_object=None):
    """Application factory for DeceptiScan."""
    app = Flask(__name__)

    app.config.from_mapping(
        APP_NAME="DeceptiScan",
        OAUTH_REDIRECT_URL=os.getenv("OAUTH_REDIRECT_URL"),
        MAX_CONTENT_LENGTH=12 * 1024 * 1024,
        PERMANENT_SESSION_LIFETIME=timedelta(days=30),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    app.config.from_object(config_object or "config.Config")

    if app.config.get("TRUST_PROXY"):
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=1,
            x_proto=1,
            x_host=1,
            x_port=1,
        )

    from .errors import register_error_handlers
    from .rate_limit import init_rate_limiting
    from .security import init_security

    init_security(app)
    init_rate_limiting(app)
    register_error_handlers(app)

    from .routes.address import address_bp
    from .routes.auth import auth_bp
    from .routes.dashboard import dashboard_bp
    from .routes.main import main_bp
    from .routes.profile import profile_bp
    from .routes.pwa import pwa_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(address_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(profile_bp)
    app.register_blueprint(pwa_bp)

    @app.context_processor
    def inject_security_alerts():
        user = session.get("user")
        if not user:
            return {
                "security_alert_count": 0,
                "notifications": [],
                "notification_count": 0,
            }

        try:
            from app.services.auth_service import supabase_for_session
            from app.services.notification_store import build_notifications
            from app.services.security_store import unread_alert_count

            client = supabase_for_session(session)
            if client is None:
                return {
                    "security_alert_count": 0,
                    "notifications": [],
                    "notification_count": 0,
                }

            alerts = 0
            if user.get("role") == "admin":
                try:
                    alerts = unread_alert_count(client=client)
                except Exception:
                    alerts = 0

            feed = build_notifications(user, client=client)
            return {
                "security_alert_count": alerts,
                "notifications": feed["items"],
                "notification_count": feed["count"],
            }
        except Exception:
            return {
                "security_alert_count": 0,
                "notifications": [],
                "notification_count": 0,
            }

    return app
