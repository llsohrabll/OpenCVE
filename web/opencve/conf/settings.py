"""Runtime configuration. Docker injects settings, never build secrets."""
import os
from urllib.parse import urlsplit
from django.core.exceptions import ImproperlyConfigured
from opencve.conf.base import *  # noqa: F403

origin = urlsplit(WEB_BASE_URL)
if not origin.hostname or origin.scheme not in {"https", "http"} or origin.path or origin.query or origin.fragment or origin.username:
    raise ImproperlyConfigured("Set a single public origin without a trailing slash")
if SECRET_KEY == "change_me" or len(SECRET_KEY) < 48:
    raise ImproperlyConfigured("Generate local secrets with deploy.py init")
ALLOWED_HOSTS = [origin.hostname]
CSRF_TRUSTED_ORIGINS = [WEB_BASE_URL]
ACCOUNT_DEFAULT_HTTP_PROTOCOL = origin.scheme
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = origin.scheme == "https"
SECURE_SSL_REDIRECT = origin.scheme == "https"
SECURE_HSTS_SECONDS = 31536000 if SECURE_SSL_REDIRECT else 0
SECURE_REFERRER_POLICY = "same-origin"
ENABLE_REGISTER = False
STATIC_URL = "/static/"
ACCOUNT_EMAIL_SUBJECT_PREFIX = "[Nightwatch] "

# Account mail and project confirmation messages use Django. Alerts use Airflow.
EMAIL_HOST = os.environ.get("SMTP_HOST", "")
EMAIL_BACKEND = "django.core.mail.backends.dummy.EmailBackend"
if EMAIL_HOST:
    EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
    EMAIL_PORT = int(os.environ["SMTP_PORT"])
    EMAIL_HOST_USER = os.environ.get("SMTP_USER", "")
    EMAIL_HOST_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
    EMAIL_USE_SSL = os.environ["SMTP_IMPLICIT_TLS"].lower() == "true"
    EMAIL_USE_TLS = os.environ["SMTP_STARTTLS"].lower() == "true"
    EMAIL_TIMEOUT = 30
    DEFAULT_FROM_EMAIL = os.environ["SMTP_FROM"]
