import os
import secrets

from flask import Flask

from project.extensions import bcrypt, csrf, db, login_manager, migrate
from project.security.headers import apply_response_security_headers


def _get_config_object(config_object=None):
    return config_object or os.environ.get("APP_SETTINGS", "config.DevelopmentConfig")


def create_app(config_object=None, config_overrides=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(_get_config_object(config_object))

    if config_overrides:
        app.config.update(config_overrides)

    if not app.config.get('SECRET_KEY'):
        if app.config.get('REQUIRE_SECRET_KEY'):
            raise RuntimeError('Set a strong SECRET_KEY before starting DocShield.')
        app.config['SECRET_KEY'] = secrets.token_hex(32)
    if app.config.get('REQUIRE_TRUSTED_HOSTS') and not app.config.get('TRUSTED_HOSTS'):
        raise RuntimeError('Set TRUSTED_HOSTS before starting with ProductionConfig.')

    db.init_app(app)
    migrate.init_app(app, db)
    bcrypt.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)

    app.cli.add_command(_seed_demo_command())
    from project.views import register_portal
    register_portal(app)

    @app.after_request
    def add_security_headers(response):
        return apply_response_security_headers(response)

    return app


@login_manager.user_loader
def load_user(user_id):
    from project.models import User

    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


def _seed_demo_command():
    import click
    from project.documents.seed import seed_demo_data

    @click.command('seed-demo')
    def seed_demo():
        """Create the two documented fictional tenants and demo accounts."""
        seed_demo_data()
        click.echo('DocShield demo tenants, users, and documents are ready.')

    return seed_demo


app = create_app()
