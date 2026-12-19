from project.security.controls import CONTROL_NAMES, configure_lab_controls


ATTACKS = ('idor', 'path_traversal', 'ssti', 'stored_xss')
DEFAULT_PROFILE = 'no-defense'
PROFILES = {
    'no-defense': frozenset(),
    'idor-only': frozenset({'idor'}),
    'path-traversal-only': frozenset({'path_traversal'}),
    'ssti-only': frozenset({'ssti'}),
    'stored-xss-only': frozenset({'stored_xss'}),
    'all-defenses': frozenset(CONTROL_NAMES),
}
CONTROL_IDS = {
    'idor': 'C-02',
    'path_traversal': 'C-03',
    'ssti': 'C-04',
    'stored_xss': 'C-05',
}


def controls_for_profile(profile, *, test_mode):
    if profile not in PROFILES:
        raise ValueError(f'Unknown profile: {profile}')
    if not test_mode:
        raise RuntimeError('Profiles are available only to the local test harness.')
    return PROFILES[profile]


def install_profile(app, profile):
    if not (app.testing or app.config.get('DOCSHIELD_LAB_MODE')) or app.debug:
        raise RuntimeError('Profiles require a non-debug test or local lab app.')
    controls = controls_for_profile(profile, test_mode=True)
    configure_lab_controls(app, controls)
    app.config['DOCSHIELD_LAB_PROFILE'] = profile
    return controls
