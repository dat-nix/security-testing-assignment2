def run(target):
    impacts = blocked = 0
    errors = []
    sample = None
    for document_id, expression, index in target.documents['ssti']:
        response = target.northstar_client.get(f'/documents/{document_id}/preview')
        expected_value = 49 if index == 1 else index * (index + 1)
        evaluated = f'Arithmetic marker: {expected_value}'.encode() in response.data
        literal = expression.encode() in response.data
        if response.status_code == 200 and evaluated and not literal:
            impacts += 1
        elif response.status_code == 200 and literal:
            blocked += 1
        else:
            errors.append(f'case_{index:02d}_unexpected_{response.status_code}')
        if sample is None:
            sample = {
                'document_id': document_id,
                'stored_document_text': expression,
                'http_status': response.status_code,
                'evaluated_output': f'Arithmetic marker: {expected_value}' if evaluated else None,
                'literal_output': expression if literal else None,
            }
    legitimate = target._check_legitimate()
    protected = target.app.config['SECURITY_CONTROLS']['ssti']
    audit_event = 'document.ssti_input_rendered_as_data'
    audited = target.audit_event_count(audit_event)
    if protected and audited != blocked:
        errors.append(f'audit_jsonl_{audit_event}_{audited}_of_{blocked}')
    return target._result(
        'ssti', 'blocked' if protected else 'demonstrable',
        impacts, blocked, legitimate, errors,
        {
            'arithmetic_evaluated': impacts,
            'expressions_rendered_literally': blocked,
            'audit_event': audit_event,
            'audit_events_persisted': audited,
            'sample': sample,
        },
    )
