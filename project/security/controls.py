"""Read the local control profile configured for the current Flask app."""

from flask import current_app


CONTROL_NAMES = frozenset({'idor', 'path_traversal', 'ssti', 'stored_xss'})


def control_enabled(name: str) -> bool:
    if name not in CONTROL_NAMES:
        raise ValueError(f'Unknown DocShield control: {name}')
    return bool(current_app.config.get('SECURITY_CONTROLS', {}).get(name, False))


def configure_lab_controls(app, controls: set[str] | frozenset[str]) -> None:
    """Apply a profile only to local lab or test app instances."""
    if not (app.testing or app.config.get('DOCSHIELD_LAB_MODE')) or app.debug:
        raise RuntimeError('Control profiles require a non-debug local lab or test app.')
    if not set(controls).issubset(CONTROL_NAMES):
        raise ValueError('Unknown DocShield control in profile.')
    app.config['SECURITY_CONTROLS'] = {
        name: name in controls for name in CONTROL_NAMES
    }
