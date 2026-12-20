def run(target):
    impacts = blocked = 0
    errors = []
    csp_present = None
    sample = None
    for index in range(1, target.case_count + 1):
        suffix = f'{index:02d}'
        payload = target._xss_text(suffix)
        try:
            document_id = target.upload_document(
                f'Stored XSS upload {suffix}', payload, f'payload-{suffix}.txt'
            )
        except (AssertionError, OSError, ValueError) as error:
            errors.append(f'case_{index:02d}_upload_{type(error).__name__}')
            continue
        response = target.victim_client.get(f'/documents/{document_id}/preview')
        raw = payload.encode() in response.data
        escaped = b'&lt;img' in response.data and not raw
        if response.status_code == 200 and raw:
            impacts += 1
        elif response.status_code == 200 and escaped:
            blocked += 1
        else:
            errors.append(f'case_{index:02d}_unexpected_{response.status_code}')
        csp_present = bool(response.headers.get('Content-Security-Policy'))
        if sample is None:
            sample = {
                'document_id': document_id,
                'upload_filename': f'payload-{suffix}.txt',
                'uploader': 'alex@northstar.example',
                'victim': 'victim@northstar.example',
                'stored_document_content': payload,
                'http_status': response.status_code,
                'raw_html_in_response': raw,
                'escaped_html_in_response': escaped,
                'csp_header_present': csp_present,
                'browser_javascript_execution_measured': False,
            }
    legitimate = target._check_legitimate()
    protected = target.app.config['SECURITY_CONTROLS']['stored_xss']
    audit_event = 'document.preview_markup_escaped'
    audited = target.audit_event_count(audit_event)
    if protected and audited != blocked:
        errors.append(f'audit_jsonl_{audit_event}_{audited}_of_{blocked}')
    return target._result(
        'stored_xss', 'blocked' if protected else 'demonstrable',
        impacts, blocked, legitimate, errors,
        {
            'raw_markup_responses': impacts,
            'escaped_markup_responses': blocked,
            'csp_header_present': csp_present,
            'audit_event': audit_event,
            'audit_events_persisted': audited,
            'sample': sample,
        },
    )
