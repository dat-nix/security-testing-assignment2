def run(target):
    impacts = blocked = 0
    errors = []
    sample = None
    for document_id, marker, index in target.documents['idor']:
        response = target.harborlight_client.get(f'/documents/{document_id}/preview')
        if response.status_code == 404:
            blocked += 1
        elif response.status_code == 200 and marker.encode() in response.data:
            impacts += 1
        else:
            errors.append(f'case_{index:02d}_unexpected_{response.status_code}')
        if sample is None:
            sample = {
                'document_id': document_id,
                'document_title': f'IDOR case {index:02d}',
                'requesting_user': 'morgan@harborlight.example',
                'requesting_tenant': 'Harborlight Probe Organization',
                'document_tenant': 'Northstar Probe Organization',
                'http_status': response.status_code,
                'synthetic_document_text_returned': marker in response.get_data(as_text=True),
                'document_text': marker if marker in response.get_data(as_text=True) else None,
            }
    legitimate = target._check_legitimate()
    protected = target.app.config['SECURITY_CONTROLS']['idor']
    audit_event = 'document.lookup_denied'
    audited = target.audit_event_count(audit_event)
    if protected and audited != blocked:
        errors.append(f'audit_jsonl_{audit_event}_{audited}_of_{blocked}')
    return target._result(
        'idor', 'blocked' if protected else 'demonstrable',
        impacts, blocked, legitimate, errors,
        {
            'foreign_document_previews': impacts,
            'denied_previews': blocked,
            'audit_event': audit_event,
            'audit_events_persisted': audited,
            'sample': sample,
        },
    )
