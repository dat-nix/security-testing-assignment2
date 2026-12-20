from flask import render_template
from flask_login import current_user, login_required
from flask_wtf.csrf import CSRFError
from sqlalchemy import select
from werkzeug.exceptions import RequestEntityTooLarge

from project.extensions import db


def register_portal(app):
    from project.documents.views import documents_blueprint
    from project.items.views import items_blueprint
    from project.models import Document, Item, Membership, Tenant
    from project.users.views import users_blueprint

    app.register_blueprint(users_blueprint)
    app.register_blueprint(items_blueprint)
    app.register_blueprint(documents_blueprint)

    @app.route('/', methods=['GET', 'POST'])
    @login_required
    def home():
        all_user_items = list(db.session.scalars(
            select(Item).where(Item.user_id == current_user.id).order_by(Item.id)
        ).all())
        memberships = db.session.scalars(
            select(Membership)
            .join(Tenant)
            .where(Membership.user_id == current_user.id)
            .order_by(Tenant.name)
        ).all()
        documents = db.session.scalars(
            select(Document)
            .join(Membership, Membership.tenant_id == Document.tenant_id)
            .where(Membership.user_id == current_user.id)
            .order_by(Document.updated_at.desc(), Document.id)
        ).all()
        return render_template('home.html', items=all_user_items, documents=documents, memberships=memberships)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        return render_template('400.html', error_message=error.description), 400

    @app.errorhandler(400)
    def bad_request(error):
        description = getattr(error, 'description', 'Bad request.')
        return render_template('400.html', error_message=description), 400

    @app.errorhandler(RequestEntityTooLarge)
    def request_too_large(_error):
        return render_template('400.html', error_message='The uploaded request is too large.'), 400

    @app.errorhandler(404)
    def page_not_found(_error):
        return render_template('404.html'), 404

    @app.errorhandler(403)
    def page_forbidden(_error):
        return render_template('403.html'), 403

    @app.errorhandler(410)
    def page_gone(_error):
        return render_template('410.html'), 410
