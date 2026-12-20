from __future__ import annotations

from io import BytesIO

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.utils import secure_filename

from project.extensions import db
from project.models import Document, Membership, Tenant
from project.security.audit import log_security_event
from .access import find_document_for_member
from .forms import DocumentForm, ImportForm
from .providers import MOCK_RESOURCES, get_mock_resource
from .storage import (
    MAX_DOCUMENT_BYTES,
    create_stored_document,
    delete_stored_document,
    load_and_render_preview,
    read_document,
    read_requested_path,
    update_stored_document,
)


documents_blueprint = Blueprint('documents', __name__, url_prefix='/documents')


@documents_blueprint.after_request
def prevent_private_document_caching(response):
    response.headers['Cache-Control'] = 'private, no-store'
    return response


def _manageable_memberships() -> list[Membership]:
    return db.session.scalars(
        select(Membership)
        .join(Tenant)
        .where(Membership.user_id == current_user.id, Membership.role.in_(['owner', 'editor']))
        .order_by(Tenant.name)
    ).all()


def _set_tenant_choices(form, memberships: list[Membership]) -> None:
    form.tenant_id.choices = [(membership.tenant_id, membership.tenant.name) for membership in memberships]


def _get_document(document_id: str) -> tuple[Document, Membership]:
    result, reason = find_document_for_member(document_id, current_user.id)
    if result is None:
        log_security_event(
            'document.lookup_rejected' if reason == 'invalid_id_format' else 'document.lookup_denied',
            actor_user_id=current_user.id,
            document_id=document_id,
            endpoint=request.endpoint,
            reason=reason,
        )
        abort(404)
    return result


def _membership_for_tenant(tenant_id: int, memberships: list[Membership]) -> Membership | None:
    return next((membership for membership in memberships if membership.tenant_id == tenant_id), None)


def _document_content(form) -> str:
    upload = form.document_file.data
    if upload and upload.filename:
        content = upload.stream.read(MAX_DOCUMENT_BYTES + 1)
        if len(content) > MAX_DOCUMENT_BYTES:
            raise ValueError(f'Document files must be at most {MAX_DOCUMENT_BYTES} bytes.')
        try:
            return content.decode('utf-8')
        except UnicodeDecodeError as error:
            raise ValueError('Upload a valid UTF-8 text file.') from error
    return form.content.data or ''


def _read_document_or_404(document: Document) -> bytes:
    try:
        return read_document(document.storage_id)
    except (OSError, ValueError) as exc:
        _log_storage_read_failure(document, exc)
        abort(404)


def _log_storage_read_failure(document: Document, error: Exception) -> None:
    log_security_event(
        'document.storage_read_failed',
        actor_user_id=current_user.id,
        document_id=document.id,
        endpoint=request.endpoint,
        reason=type(error).__name__,
    )


def _read_requested_path_or_404(document: Document, path_value: str) -> bytes:
    try:
        return read_requested_path(path_value)
    except (OSError, ValueError, RuntimeError) as exc:
        log_security_event(
            'document.requested_path_rejected',
            actor_user_id=current_user.id,
            document_id=document.id,
            endpoint=request.endpoint,
            reason=type(exc).__name__,
        )
        abort(404)


@documents_blueprint.route('', methods=['GET'])
@login_required
def index():
    documents = db.session.scalars(
        select(Document)
        .join(Membership, Membership.tenant_id == Document.tenant_id)
        .where(Membership.user_id == current_user.id)
        .order_by(Document.updated_at.desc(), Document.id)
    ).all()
    memberships = db.session.scalars(
        select(Membership).join(Tenant).where(Membership.user_id == current_user.id).order_by(Tenant.name)
    ).all()
    return render_template('documents/index.html', documents=documents, memberships=memberships)


@documents_blueprint.route('/new', methods=['GET'])
@login_required
def new():
    form = DocumentForm()
    memberships = _manageable_memberships()
    _set_tenant_choices(form, memberships)
    return render_template('documents/form.html', form=form, heading='Create document', mode='create')


@documents_blueprint.route('', methods=['POST'])
@login_required
def create():
    form = DocumentForm()
    memberships = _manageable_memberships()
    _set_tenant_choices(form, memberships)
    if not memberships:
        abort(403)
    if form.validate_on_submit():
        membership = _membership_for_tenant(form.tenant_id.data, memberships)
        if membership is None:
            log_security_event(
                'document.create_denied',
                actor_user_id=current_user.id,
                tenant_id=form.tenant_id.data,
                endpoint=request.endpoint,
                reason='no_manage_membership',
            )
            abort(403)
        try:
            content = _document_content(form)
            document = create_stored_document(
                membership.tenant_id,
                current_user.id,
                form.title.data,
                form.description.data,
                content,
            )
        except ValueError as error:
            form.document_file.errors.append(str(error))
            return render_template('documents/form.html', form=form, heading='Create document', mode='create'), 400
        except (OSError, SQLAlchemyError):
            db.session.rollback()
            flash('The document could not be saved.', 'danger')
        else:
            flash('Document created.', 'success')
            return redirect(url_for('documents.detail', document_id=document.id))
    return render_template('documents/form.html', form=form, heading='Create document', mode='create'), 400


@documents_blueprint.route('/import', methods=['GET', 'POST'])
@login_required
def import_resource():
    form = ImportForm()
    memberships = _manageable_memberships()
    _set_tenant_choices(form, memberships)
    form.resource_id.choices = [(key, resource['title']) for key, resource in MOCK_RESOURCES.items()]
    if request.method == 'POST':
        if not memberships:
            abort(403)
        if form.validate_on_submit():
            membership = _membership_for_tenant(form.tenant_id.data, memberships)
            resource = get_mock_resource(form.resource_id.data)
            if membership is None:
                log_security_event(
                    'document.import_denied',
                    actor_user_id=current_user.id,
                    tenant_id=form.tenant_id.data,
                    endpoint=request.endpoint,
                    reason='no_manage_membership',
                )
                abort(403)
            if resource is None:
                log_security_event(
                    'document.import_rejected',
                    actor_user_id=current_user.id,
                    endpoint=request.endpoint,
                    reason='unknown_resource_key',
                )
                abort(400)
            try:
                document = create_stored_document(
                    membership.tenant_id,
                    current_user.id,
                    resource['title'],
                    resource['description'],
                    resource['content'],
                )
            except (OSError, SQLAlchemyError):
                db.session.rollback()
                flash('The resource could not be imported.', 'danger')
            else:
                flash('Document imported.', 'success')
                return redirect(url_for('documents.detail', document_id=document.id))
    return render_template('documents/import.html', form=form), 400 if request.method == 'POST' else 200


@documents_blueprint.route('/<string:document_id>')
@login_required
def detail(document_id: str):
    document, membership = _get_document(document_id)
    return render_template('documents/detail.html', document=document, can_manage=membership.can_manage_documents())


@documents_blueprint.route('/<string:document_id>/preview')
@login_required
def preview(document_id: str):
    document, _membership = _get_document(document_id)
    try:
        return load_and_render_preview(document)
    except (OSError, ValueError, UnicodeError) as exc:
        _log_storage_read_failure(document, exc)
        abort(404)


@documents_blueprint.route('/<string:document_id>/download')
@login_required
def download(document_id: str):
    document, _membership = _get_document(document_id)
    path_value = request.args.get('path')
    content = (
        _read_requested_path_or_404(document, path_value)
        if path_value is not None
        else _read_document_or_404(document)
    )
    download_name = secure_filename(document.title) or 'document'
    return send_file(
        BytesIO(content),
        mimetype='text/plain',
        as_attachment=True,
        download_name=f'{download_name}.txt',
        max_age=0,
    )


@documents_blueprint.route('/<string:document_id>/edit', methods=['GET', 'POST'])
@login_required
def edit(document_id: str):
    document, membership = _get_document(document_id)
    if not membership.can_manage_documents():
        log_security_event(
            'document.edit_denied',
            actor_user_id=current_user.id,
            document_id=document.id,
            tenant_id=document.tenant_id,
            endpoint=request.endpoint,
            reason='insufficient_role',
        )
        abort(403)
    form = DocumentForm()
    memberships = _manageable_memberships()
    _set_tenant_choices(form, memberships)
    if request.method == 'GET':
        form.tenant_id.data = document.tenant_id
        form.title.data = document.title
        form.description.data = document.description
        form.content.data = _read_document_or_404(document).decode('utf-8')
    elif form.validate_on_submit():
        new_membership = _membership_for_tenant(form.tenant_id.data, memberships)
        if new_membership is None:
            log_security_event(
                'document.move_denied',
                actor_user_id=current_user.id,
                document_id=document.id,
                tenant_id=form.tenant_id.data,
                endpoint=request.endpoint,
                reason='no_manage_membership',
            )
            abort(403)
        try:
            content = _document_content(form)
        except ValueError as error:
            form.document_file.errors.append(str(error))
            return render_template('documents/form.html', form=form, heading='Edit document', mode='edit', document=document), 400
        try:
            update_stored_document(
                document,
                new_membership.tenant_id,
                form.title.data,
                form.description.data,
                content,
            )
        except (OSError, SQLAlchemyError, ValueError):
            db.session.rollback()
            flash('The document could not be saved.', 'danger')
            return render_template('documents/form.html', form=form, heading='Edit document', mode='edit', document=document), 400
        flash('Document updated.', 'success')
        return redirect(url_for('documents.detail', document_id=document.id))
    return render_template('documents/form.html', form=form, heading='Edit document', mode='edit', document=document), (400 if request.method == 'POST' else 200)


@documents_blueprint.route('/<string:document_id>/delete', methods=['POST'])
@login_required
def delete(document_id: str):
    document, membership = _get_document(document_id)
    if not membership.can_manage_documents():
        log_security_event(
            'document.delete_denied',
            actor_user_id=current_user.id,
            document_id=document.id,
            tenant_id=document.tenant_id,
            endpoint=request.endpoint,
            reason='insufficient_role',
        )
        abort(403)
    delete_stored_document(document)
    flash('Document deleted.', 'success')
    return redirect(url_for('documents.index'))
