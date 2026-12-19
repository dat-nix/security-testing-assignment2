from datetime import timedelta

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from project.extensions import db
from project.models import Membership, Tenant, User
from project.time_utils import utc_now
from .forms import LoginForm, PasswordForm, RegisterForm


users_blueprint = Blueprint('users', __name__, template_folder='templates')


def get_user_by_email(email: str) -> User | None:
    return db.session.scalar(select(User).where(User.email == email))


@users_blueprint.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm(request.form)
    if request.method == 'POST' and form.validate_on_submit():
        try:
            user = User(form.email.data, form.password.data)
            user.authenticated = True
            # Email is the local account name; this project does not send email.
            db.session.add(user)
            db.session.flush()
            tenant = Tenant(name=f'{user.email[:140]} Workspace')
            db.session.add(tenant)
            db.session.flush()
            db.session.add(Membership(tenant_id=tenant.id, user_id=user.id, role='owner'))
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash('That account name is already registered.', 'danger')
            return render_template('register.html', form=form), 400

        session.clear()
        login_user(user)
        flash('Account and workspace created.', 'success')
        return redirect(url_for('home'))

    return render_template('register.html', form=form)


@users_blueprint.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm(request.form)
    if request.method == 'POST' and form.validate_on_submit():
        user = get_user_by_email(form.email.data)
        if user is not None and user.is_correct_password(form.password.data):
            user.authenticated = True
            user.last_logged_in = user.current_logged_in
            user.current_logged_in = utc_now()
            db.session.commit()
            session.clear()
            login_user(user)
            flash('Welcome back! You are now successfully logged in.', 'success')
            return redirect(url_for('home'))
        flash('Incorrect login credentials.', 'danger')

    return render_template('login.html', form=form)


@users_blueprint.route('/user_profile')
@login_required
def user_profile():
    return render_template('user_profile.html')


@users_blueprint.route('/admin_view_users')
@login_required
def admin_view_users():
    if current_user.role != 'admin':
        abort(403)
    users = db.session.scalars(select(User).order_by(User.id)).all()
    return render_template('admin_view_users.html', users=users)


@users_blueprint.route('/admin_dashboard')
@login_required
def admin_dashboard():
    if current_user.role != 'admin':
        abort(403)
    users = db.session.scalars(select(User).order_by(User.id)).all()
    kpi_mau = db.session.scalar(
        select(func.count(User.id)).where(User.last_logged_in > (utc_now() - timedelta(days=30)))
    ) or 0
    total_users = db.session.scalar(select(func.count(User.id))) or 0
    kpi_mau_percentage = 0 if total_users == 0 else (100 / total_users) * kpi_mau
    return render_template(
        'admin_dashboard.html',
        users=users,
        kpi_mau=kpi_mau,
        kpi_total_users=total_users,
        kpi_mau_percentage=kpi_mau_percentage,
    )


@users_blueprint.route('/logout', methods=['POST'])
@login_required
def logout():
    user = current_user
    user.authenticated = False
    db.session.commit()
    logout_user()
    flash('Goodbye! You are now logged out.', 'info')
    return redirect(url_for('users.login'))


@users_blueprint.route('/password_change', methods=['GET', 'POST'])
@login_required
def user_password_change():
    form = PasswordForm()
    if request.method == 'POST' and form.validate_on_submit():
        current_user.password = form.password.data
        db.session.commit()
        flash('Password has been updated!', 'success')
        return redirect(url_for('users.user_profile'))
    return render_template('password_change.html', form=form)
