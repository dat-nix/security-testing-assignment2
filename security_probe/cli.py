import argparse
import sys

from .profiles import ATTACKS, DEFAULT_PROFILE, PROFILES
from .scenarios import SCENARIOS


def main(argv=None):
    parser = argparse.ArgumentParser(description='Run local DocShield security scenarios')
    commands = parser.add_subparsers(dest='command', required=True)

    run = commands.add_parser('run', help='Run one attack or all attacks for a profile')
    run.add_argument('--scenario', choices=['all', *ATTACKS], default='all')
    run.add_argument('--profile', choices=PROFILES, default=DEFAULT_PROFILE)
    run.add_argument('--output')

    matrix = commands.add_parser('matrix', help='Run the six-profile matrix')
    matrix.add_argument('--profile', choices=['all', *PROFILES], default='all')
    matrix.add_argument('--output')

    serve = commands.add_parser('serve', help='Serve a temporary profile on loopback')
    serve.add_argument('--profile', choices=PROFILES, default=DEFAULT_PROFILE)
    serve.add_argument('--port', type=int, default=5001)

    render = commands.add_parser('render-matrix', help='Create CSV and PNG from observed JSON')
    render.add_argument('--input', default='security_probe/results/profile-matrix.json')

    args = parser.parse_args(argv)
    if args.command == 'serve':
        if not 1024 <= args.port <= 65535:
            parser.error('port must be between 1024 and 65535')
        from .target import Target

        Target(args.profile).serve_local_app(args.port)
        return 0
    if args.command == 'render-matrix':
        from .render_matrix import render_matrix

        render_matrix(args.input)
        return 0

    from .runner import run_profile_matrix

    if args.command == 'matrix':
        selected = list(PROFILES) if args.profile == 'all' else [args.profile]
        output = args.output or 'security_probe/results/profile-matrix.json'
        result = run_profile_matrix(selected, test_mode=True, output_path=output)
    else:
        selected = list(SCENARIOS) if args.scenario == 'all' else [args.scenario]
        output = args.output or f'security_probe/results/{args.profile}-{args.scenario}.json'
        result = run_profile_matrix(
            [args.profile], selected, test_mode=True, output_path=output
        )
    return 0 if result['summary']['failed'] == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
