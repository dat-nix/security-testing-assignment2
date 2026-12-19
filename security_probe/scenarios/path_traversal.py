def run(target):
    impacts = blocked = 0
    errors = []
    sample = None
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
        if sample is None:
            content_returned = marker.encode() in response.data
            sample = {
                'document_id': document_id,
                'requested_path': path_value,
                'sentinel_filename': sentinel_path.rsplit('/', 1)[-1],
                'http_status': response.status_code,
                'sentinel_content_returned': content_returned,
                'sentinel_content': marker if content_returned else None,
            }
    legitimate = target._check_legitimate(download=True)
    protected = target.app.config['SECURITY_CONTROLS']['path_traversal']
    return target._result(
        'path_traversal', 'blocked' if protected else 'demonstrable',
        impacts, blocked, legitimate, errors,
        {'sentinel_reads': impacts, 'rejected_paths': blocked, 'sample': sample},
    )
