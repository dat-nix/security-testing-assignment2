def run(target):
    impacts = blocked = 0
    errors = []
    for document_id, marker, index, path_value, sentinel_path in target.documents['path_traversal']:
        target.app.config['LAB_PATH_SENTINEL'] = sentinel_path
        response = target.northstar_client.get(
            f'/documents/{document_id}/download', query_string={'path': path_value}
        )
        if response.status_code == 200 and marker.encode() in response.data:
            impacts += 1
        elif response.status_code == 404:
            blocked += 1
        else:
            errors.append(f'case_{index:02d}_unexpected_{response.status_code}')
    legitimate = target._check_legitimate(download=True)
    protected = target.app.config['SECURITY_CONTROLS']['path_traversal']
    return target._result(
        'path_traversal', 'blocked' if protected else 'demonstrable',
        impacts, blocked, legitimate, errors,
        {'sentinel_reads': impacts, 'rejected_paths': blocked},
    )
