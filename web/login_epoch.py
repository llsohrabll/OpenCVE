"""Gunicorn loads this once in the parent, before forking web workers."""

import os
import secrets

# Retire outstanding challenges on a web restart or a database restore.
# Shared attempt windows remain in PostgreSQL under a separate stable key.
os.environ["OPENCVE_LOGIN_PROTECTION_EPOCH"] = secrets.token_hex(32)
