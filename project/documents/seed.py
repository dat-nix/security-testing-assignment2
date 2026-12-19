"""Idempotent seed data for local development and functional evaluation."""

from sqlalchemy import select

from project.extensions import db
from project.models import Document, Membership, Tenant, User
from .storage import write_document


DEMO_TENANTS = (
    {
        'name': 'Northstar Research Group',
        'users': (
            ('alex@northstar.example', 'NorthstarDemo!2026', 'owner'),
            ('jamie@northstar.example', 'NorthstarDemo!2026', 'editor'),
        ),
        'documents': (
            ('Quarterly Access Review', 'Internal access review for the research workspace.',
             'Quarterly access review\n\nAll sample research accounts were reviewed on 2026-01-15.', '0'),
            ('Research Data Handling', 'Internal handling procedure for the research workspace.',
             'Research data handling\n\nStore approved working copies in the team repository.', None),
            ('Preview Calculation', 'Template preview example for a quarterly review.',
             'Review calculation: {{ 7 * 7 }}\n'
             'Runtime check: {{ cycler.__init__.__globals__.os.name }}\n'
             'File marker: {{ cycler.__init__.__globals__.__builtins__.open("security_probe/fixtures/ssti_sentinel.txt").read() }}', '2'),
            ('Browser Preview Notice', 'A browser rendering demonstration.',
             '<img src="x" onerror="alert(\'DocShield stored XSS demo\')">', '3'),
        ),
    },
    {
        'name': 'Harborlight Community Health',
        'users': (
            ('morgan@harborlight.example', 'HarborlightDemo!2026', 'owner'),
            ('riley@harborlight.example', 'HarborlightDemo!2026', 'editor'),
        ),
        'documents': (
            ('Records Retention Schedule', 'Records retention schedule for the community health organization.',
             'Records retention schedule\n\nRetain routine operational records for the approved period.', None),
            ('Vendor Review Notes', 'Internal review of a fictional service provider.',
             'Vendor review\n\nThe sample provider review is complete.', None),
            ('Confidential Client Portfolio', 'Fictional client details and internal planning notes.',
             'CONFIDENTIAL — SYNTHETIC DEMONSTRATION DATA\n\n'
             'No real person, customer, or company information is included.\n\n'
             'CLIENT PROFILE\nName: Riley Example\nDate of birth: 1988-04-15\n'
             'Member ID: HCH-DEMO-0007\nEmail: riley.example@example.invalid\n'
             'Phone: +1-202-555-0147\nAddress: 12 Example Lane, Sample City\n\n'
             'INTERNAL PLANNING NOTE\nProject Seaglass is a fictional service expansion proposal.\n'
             'Planning ceiling: USD 2.4 million. Internal review code: LANTERN.', '1'),
        ),
    },
)


def seed_demo_data() -> None:
    for tenant_data in DEMO_TENANTS:
        tenant = db.session.scalar(select(Tenant).where(Tenant.name == tenant_data['name']))
        if tenant is None:
            tenant = Tenant(name=tenant_data['name'])
            db.session.add(tenant)
            db.session.flush()

        tenant_users = []
        for email, password, role in tenant_data['users']:
            user = db.session.scalar(select(User).where(User.email == email))
            if user is None:
                user = User(email=email, password=password)
                db.session.add(user)
                db.session.flush()
            membership = db.session.scalar(
                select(Membership).where(
                    Membership.tenant_id == tenant.id,
                    Membership.user_id == user.id,
                )
            )
            if membership is None:
                db.session.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
            else:
                membership.role = role
            tenant_users.append((user, role))
        db.session.flush()

        owner = next(user for user, role in tenant_users if role == 'owner')
        for title, description, content, document_id in tenant_data['documents']:
            document = db.session.scalar(
                select(Document).where(Document.tenant_id == tenant.id, Document.title == title)
            )
            if document is None:
                if document_id and db.session.get(Document, document_id) is not None:
                    raise ValueError(f'Demo document ID is already in use: {document_id}')
                storage_id = write_document(content)
                document = Document(
                    id=document_id,
                    tenant_id=tenant.id,
                    created_by_id=owner.id,
                    title=title,
                    description=description,
                    storage_id=storage_id,
                    content_type='text/plain',
                )
                db.session.add(document)
            elif document_id and document.id != document_id:
                occupant = db.session.get(Document, document_id)
                if occupant is not None and occupant is not document:
                    raise ValueError(f'Demo document ID is already in use: {document_id}')
                document.id = document_id
        db.session.commit()
