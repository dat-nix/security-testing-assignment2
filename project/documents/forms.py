from flask_wtf import FlaskForm
from wtforms import SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Optional, ValidationError

from .storage import MAX_DOCUMENT_BYTES


def utf8_byte_limit(form, field):
    if len(field.data.encode('utf-8')) > MAX_DOCUMENT_BYTES:
        raise ValidationError(f'Document text must be at most {MAX_DOCUMENT_BYTES} UTF-8 bytes.')


class DocumentForm(FlaskForm):
    tenant_id = SelectField('Organization', coerce=int, validators=[DataRequired()])
    title = StringField('Document title', validators=[DataRequired(), Length(max=200)])
    description = StringField('Description', validators=[Optional(), Length(max=500)])
    content = TextAreaField(
        'Document text',
        validators=[DataRequired(), Length(max=MAX_DOCUMENT_BYTES), utf8_byte_limit],
    )
    submit = SubmitField('Save document')


class ImportForm(FlaskForm):
    tenant_id = SelectField('Organization', coerce=int, validators=[DataRequired()])
    resource_id = SelectField('Mock resource', validators=[DataRequired()])
    submit = SubmitField('Import resource')
