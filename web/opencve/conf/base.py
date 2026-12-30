"""
Use the `opencve/conf/.env` file to customize the required settings
and the `opencve/conf/settings.py` file to override the other ones.
"""

import environ

from pathlib import Path

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env()
env.prefix = "OPENCVE_"
environ.Env.read_env(BASE_DIR / "opencve/conf/.env")

SECRET_KEY = env.str("SECRET_KEY", default="change_me")
DEBUG = False

ALLOWED_HOSTS = ["*"]


# Application definition
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.humanize",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.postgres",
    "django_extensions",
    "allauth",
    "allauth.account",
    "allauth.mfa",
    "allauth.socialaccount",
    "auditlog",
    "crispy_forms",
    "crispy_bootstrap3",
    "rest_framework",
    "drf_spectacular",
    "drf_spectacular_sidecar",
    "dashboards",
    "changes",
    "cves",
    "onboarding",
    "authorization",
    "organizations",
    "projects",
    "users",
    "views",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "opencve.security.ContentSecurityPolicy",
    "users.admission.LoginPeer",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "cves.middlewares.SanitizeInputMiddleware",
    "onboarding.middlewares.OnboardingMiddleware",
    "organizations.middlewares.OrganizationMiddleware",
    "auditlog.middleware.AuditlogMiddleware",
]

ROOT_URLCONF = "opencve.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "opencve.context_processors.canonical_url_context",
                "opencve.context_processors.feature_flags",
                "authorization.context_processors.accessible_projects_for_request",
            ],
        },
    },
]

WSGI_APPLICATION = "opencve.wsgi.application"

AUTHENTICATION_BACKENDS = [
    "users.password_backend.AdmittedBackend",
    "django.contrib.auth.backends.ModelBackend",
    "allauth.account.auth_backends.AuthenticationBackend",
]

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "DEBUG",
    },
}

# Database
DATABASES = {
    "default": env.db(
        "DATABASE_URL",
        default="postgresql://username:password@example.com:5432/opencve_web",
    )
}

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]

# Password hashers
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
    "django.contrib.auth.hashers.ScryptPasswordHasher",
    "django.contrib.auth.hashers.BCryptPasswordHasher",
]

# Internationalization
LANGUAGE_CODE = "en-us"

TIME_ZONE = "UTC"

USE_I18N = True

USE_TZ = True


# Static files (CSS, JavaScript, Images)
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = "/app/static/"

# Default primary key field type
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Template used by Django-Crispy
CRISPY_TEMPLATE_PACK = "bootstrap3"

# Redirection page for authentication
LOGIN_REDIRECT_URL = "attention"
LOGOUT_REDIRECT_URL = "cves"
LOGIN_URL = "account_login"

# User settings
AUTH_USER_MODEL = "users.User"
ACCOUNT_CHANGE_EMAIL = True
ACCOUNT_SIGNUP_FIELDS = ["email*", "username*", "password1*", "password2*"]
ACCOUNT_EMAIL_VERIFICATION = "mandatory"
ACCOUNT_EMAIL_SUBJECT_PREFIX = "[OpenCVE] "
ACCOUNT_LOGOUT_REDIRECT_URL = "account_login"
ACCOUNT_LOGIN_METHODS = {"username", "email"}
# Keep allauth MFA and code limits. The shared database owns password failures
# across browser and Basic clients instead of resetting a per-process counter.
ACCOUNT_RATE_LIMITS = {"login_failed": None}
LOGIN_PROTECTION_KEY = env.str("LOGIN_PROTECTION_KEY", default="")
LOGIN_PROTECTION_EPOCH = env.str("LOGIN_PROTECTION_EPOCH", default="1")
LOGIN_COMPOSE_PROXY = env.bool("LOGIN_COMPOSE_PROXY", default=False)
ACCOUNT_FORMS = {
    "login": "users.forms.LoginForm",
    "signup": "users.forms.RegisterForm",
    "reset_password": "users.forms.PasswordResetForm",
    "reset_password_from_key": "users.forms.SetPasswordForm",
}
SOCIALACCOUNT_FORMS = {"signup": "users.forms.CustomSocialSignupForm"}
SOCIALACCOUNT_AUTO_SIGNUP = False
SOCIALACCOUNT_EMAIL_REQUIRED = False
SOCIALACCOUNT_EMAIL_AUTHENTICATION = True
SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT = True
ACCOUNT_ADAPTER = "users.adapters.AccountAdapter"
SOCIALACCOUNT_ADAPTER = "users.adapters.SocialAccountAdapter"

# Audit Logs
# serialize_data=True (with serialize_auditlog_fields_only=True) for org-scoped models
# so DELETE entries store serialized_data and can be included in organization audit log view
AUDITLOG_INCLUDE_TRACKING_MODELS = (
    {"model": "dashboards.Dashboard", "exclude_fields": ["updated_at"]},
    {"model": "organizations.Organization", "exclude_fields": ["updated_at"]},
    {
        "model": "organizations.Membership",
        "exclude_fields": ["updated_at", "key"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.CveTracker",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "organizations.OrganizationAPIToken",
        "exclude_fields": ["last_used_at", "updated_at", "token_hash"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.Project",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.ProjectMembership",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.Notification",
        "exclude_fields": ["updated_at", "configuration"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.Automation",
        "exclude_fields": ["updated_at", "last_execution_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "projects.CveComment",
        "exclude_fields": ["updated_at", "edited"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {"model": "users.UserTag", "exclude_fields": ["updated_at"]},
    {"model": "users.CveTag", "exclude_fields": ["updated_at"]},
    {
        "model": "views.View",
        "exclude_fields": ["updated_at"],
        "serialize_data": True,
        "serialize_auditlog_fields_only": True,
    },
    {
        "model": "users.User",
        "mask_fields": ["password"],
        "exclude_fields": ["updated_at"],
    },
)

# Email backend
EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"

# Internal IPs
INTERNAL_IPS = ["127.0.0.1"]
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "opencve.api.v1.authentication.OrganizationTokenAuthentication",
        "opencve.api.limited.LimitedBasicAuthentication",
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "opencve.api.v1.permissions.IsAuthenticatedOrOrganizationToken"
    ],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 10,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "EXCEPTION_HANDLER": "opencve.api.exceptions.api_exception_handler",
}

SPECTACULAR_SETTINGS = {
    "TITLE": "OpenCVE API v2",
    "DESCRIPTION": "OpenCVE REST API v2.",
    "VERSION": "2.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    # The reference belongs to the web console. API data views use organization tokens.
    "SERVE_AUTHENTICATION": ["rest_framework.authentication.SessionAuthentication"],
    "SERVE_PERMISSIONS": ["rest_framework.permissions.IsAuthenticated"],
    "SWAGGER_UI_DIST": "SIDECAR",
    "SWAGGER_UI_FAVICON_HREF": "SIDECAR",
    "REDOC_DIST": "SIDECAR",
    "SWAGGER_UI_SETTINGS": {
        "persistAuthorization": False,
        "validatorUrl": None,
        "tryItOutEnabled": True,
    },
    "ENUM_NAME_OVERRIDES": {},
    "COMPONENT_SPLIT_REQUEST": True,
}

# Enforce per-endpoint scopes on tokens
API_SCOPES_ENABLED = True

# Paths to the form class used on the organization tokens page
ORGANIZATION_TOKEN_FORM_CLASS = "organizations.forms.OrganizationAPITokenForm"

# Paths to the view class used on the organization tokens page
ORGANIZATION_TOKENS_VIEW_CLASS = "organizations.views.OrganizationEditTokensView"

# Authorization (ACL)
AUTHORIZATION_PROJECT_PERMISSION_SOURCES = [
    "authorization.resolvers.sources.OrgImplicitPermissionSource",
    "authorization.resolvers.sources.DirectProjectMembershipSource",
]
AUTHORIZATION_ACCESSIBLE_PROJECTS_QUERYSET_EXTENSIONS = []

# Number of days to keep the activation link active
ACCOUNT_EMAIL_CONFIRMATION_EXPIRE_DAYS = 7

# The default protocol used for when generating accounts URLs
ACCOUNT_DEFAULT_HTTP_PROTOCOL = "http"

# Number of vendors and products to display the CVE listing
COUNT_EXCERPT = 3

# The local folder where the repository `opencve-kb` is cloned
KB_REPO_PATH = env.str("KB_REPO_PATH", default="/path/to/kb")

# The local folder where the repository `cvelistV5` is cloned
MITRE_REPO_PATH = env.str("MITRE_REPO_PATH", default="/path/to/mitre")

# The local folder where the repository `opencve-nvd` is cloned
NVD_REPO_PATH = env.str("NVD_REPO_PATH", default="/path/to/nvd")

# The local folder where the repository `opencve-redhat` is cloned
REDHAT_REPO_PATH = env.str("REDHAT_REPO_PATH", default="/path/to/redhat")

# The local folder where the repository `vulnrichment` is cloned
VULNRICHMENT_REPO_PATH = env.str(
    "VULNRICHMENT_REPO_PATH", default="/path/to/vulnrichment"
)

# OpenCVE v1 database URI, used to migrate data from v1 to v2
V1_DATABASE = env.db(
    "V1_DATABASE",
    default="postgresql://username:password@example.com:5432/opencve_v1",
)

# Redirect user to onboarding view if they do not belong to an organization
ENABLE_ONBOARDING = True

# Allow new account registration (regular signup and social signup)
ENABLE_REGISTER = True

# Maximum number of fields to allow in a CVE Advanced Search query
CVES_ADVANCED_SEARCH_MAX_FIELDS = 5

# Seconds for webhook/Slack "Try notification" HTTP requests
NOTIFICATION_TRY_TIMEOUT = 30

# Base URL
WEB_BASE_URL = env.str("WEB_BASE_URL", default="https://app.opencve.io")
