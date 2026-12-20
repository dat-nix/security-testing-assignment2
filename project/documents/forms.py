from flask_wtf import FlaskForm
from wtforms import FileField, SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Optional, ValidationError

from .storage import MAX_DOCUMENT_BYTES


def utf8_byte_limit(form, field):
    if len((field.data or '').encode('utf-8')) > MAX_DOCUMENT_BYTES:
        raise ValidationError(f'Document text must be at most {MAX_DOCUMENT_BYTES} UTF-8 bytes.')


class DocumentForm(FlaskForm):
    tenant_id = SelectField('Organization', coerce=int, validators=[DataRequired()])
    title = StringField('Document title', validators=[DataRequired(), Length(max=200)])
    description = StringField('Description', validators=[Optional(), Length(max=500)])
    document_file = FileField('Upload UTF-8 text file')
    content = TextAreaField(
        'Document text',
        validators=[Optional(), Length(max=MAX_DOCUMENT_BYTES), utf8_byte_limit],
    )
    submit = SubmitField('Save document')

    def validate_document_file(self, field):
        upload = field.data
        if upload and upload.filename and not upload.filename.lower().endswith('.txt'):
            raise ValidationError('Upload a .txt file.')

    def validate(self, extra_validators=None):
        valid = super().validate(extra_validators=extra_validators)
        upload = self.document_file.data
        has_upload = bool(upload and upload.filename)
        has_text = bool((self.content.data or '').strip())
        if not has_upload and not has_text:
            self.content.errors.append('Enter document text or upload a .txt file.')
            valid = False
        return valid


class ImportForm(FlaskForm):
    tenant_id = SelectField('Organization', coerce=int, validators=[DataRequired()])
    resource_id = SelectField('Mock resource', validators=[DataRequired()])
    submit = SubmitField('Import resource')
