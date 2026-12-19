def run(target):
    impacts = blocked = 0
    errors = []
    for document_id, marker, index in target.documents['idor']:
        response = target.harborlight_client.get(f'/documents/{document_id}/preview')
        if response.status_code == 404:
            blocked += 1
        elif response.status_code == 200 and marker.encode() in response.data:
            impacts += 1
        else:
            errors.append(f'case_{index:02d}_unexpected_{response.status_code}')
    legitimate = target._check_legitimate()
    protected = target.app.config['SECURITY_CONTROLS']['idor']
    return target._result(
        'idor', 'blocked' if protected else 'demonstrable',
        impacts, blocked, legitimate, errors,
        {'foreign_document_previews': impacts, 'denied_previews': blocked},
    )
