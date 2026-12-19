#!/bin/sh
set -eu

flask --app project:app db upgrade
flask --app project:app seed-demo
exec gunicorn --bind 0.0.0.0:5000 --workers 1 --threads 4 --access-logfile - project:app
