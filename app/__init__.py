from flask import Flask


def create_app(config_object=None):
    """Application factory for DeceptiScan."""
    app = Flask(__name__)

    app.config.from_mapping(
        APP_NAME="DeceptiScan",
        SECRET_KEY="dev-secret-key-change-in-production",
    )

    if config_object:
        app.config.from_object(config_object)

    from .routes.auth import auth_bp
    from .routes.dashboard import dashboard_bp
    from .routes.main import main_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    return app
