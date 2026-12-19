def run(target):
    impacts = blocked = 0
    errors = []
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
    legitimate = target._check_legitimate()
    protected = target.app.config['SECURITY_CONTROLS']['ssti']
    return target._result(
        'ssti', 'blocked' if protected else 'demonstrable',
        impacts, blocked, legitimate, errors,
        {'arithmetic_evaluated': impacts, 'expressions_rendered_literally': blocked},
    )
