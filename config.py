import os
from dotenv import load_dotenv

basedir = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(basedir, '.flaskenv'))
load_dotenv(os.path.join(basedir, '.env'))
TOP_LEVEL_DIR = os.path.abspath(os.curdir)


def _get_database_uri():
    database_uri = os.environ.get('DATABASE_URL')
    if database_uri and database_uri.startswith('postgres://'):
        return database_uri.replace('postgres://', 'postgresql://', 1)
    if database_uri:
        return database_uri
    return 'sqlite:///' + os.path.join(basedir, 'app.db')


def _get_bool_env(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {'1', 'true', 'yes', 'on'}


def _get_secret_key():
    value = os.environ.get('SECRET_KEY')
    if value and len(value) >= 32 and value not in {
        'change-me', 'add-your-random-key-here', 'replace-with-a-random-secret',
    }:
        return value
    return None


def _get_trusted_hosts():
    value = os.environ.get('TRUSTED_HOSTS', '')
    return [host.strip() for host in value.split(',') if host.strip()] or None


class Config(object):
    DEBUG = False
    TESTING = False
    CSRF_ENABLED = True
    SECRET_KEY = _get_secret_key()
    REQUIRE_SECRET_KEY = False
    SQLALCHEMY_DATABASE_URI = _get_database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = _get_bool_env('SESSION_COOKIE_SECURE', False)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SECURE = _get_bool_env('SESSION_COOKIE_SECURE', False)
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 12
    MAX_CONTENT_LENGTH = 1_000_000
    MAX_FORM_MEMORY_SIZE = 1_000_000
    MAX_FORM_PARTS = 20
    DOCUMENT_STORAGE_PATH = os.environ.get(
        'DOCUMENT_STORAGE_PATH', os.path.join(basedir, 'instance', 'documents')
    )
    AUDIT_LOG_PATH = os.environ.get(
        'AUDIT_LOG_PATH', os.path.join(basedir, 'instance', 'audit.jsonl')
    )
    LAB_PATH_SENTINEL = os.path.join(
        basedir, 'security_probe', 'fixtures', 'path_traversal_sentinel.txt'
    )
    DOCSHIELD_LAB_MODE = False
    SECURITY_CONTROLS = {
        'idor': True,
        'path_traversal': True,
        'ssti': True,
        'stored_xss': True,
    }
    BCRYPT_LOG_ROUNDS = 15


class ProductionConfig(Config):
    DEBUG = False
    REQUIRE_SECRET_KEY = True
    SESSION_COOKIE_SECURE = _get_bool_env('SESSION_COOKIE_SECURE', True)
    REMEMBER_COOKIE_SECURE = _get_bool_env('SESSION_COOKIE_SECURE', True)
    TRUSTED_HOSTS = _get_trusted_hosts()
    REQUIRE_TRUSTED_HOSTS = True


class StagingConfig(Config):
    DEVELOPMENT = True
    DEBUG = False


class DevelopmentConfig(Config):
    DEVELOPMENT = True
    DEBUG = False
    DOCSHIELD_LAB_MODE = True
    SECURITY_CONTROLS = {
        'idor': False,
        'path_traversal': False,
        'ssti': False,
        'stored_xss': False,
    }


class ContainerLabConfig(DevelopmentConfig):
    REQUIRE_CONTAINER_LAB = True


class TestingConfig(Config):
    TESTING = True
    DOCSHIELD_LAB_MODE = True
    WTF_CSRF_ENABLED = False
    BCRYPT_LOG_ROUNDS = 4
