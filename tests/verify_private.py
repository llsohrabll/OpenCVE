"""Exercise authenticated routes inside a transaction. Intended for disposable test DBs."""
import secrets
from urllib.parse import urlsplit
from unittest.mock import patch

from allauth.account.models import EmailAddress
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.db import transaction
from django.test import Client
from django.utils.timezone import now

from organizations.models import Membership, Organization
from projects.models import Project

username = "test-" + secrets.token_hex(5)
password = secrets.token_urlsafe(27)
email = username + "@example.invalid"
with transaction.atomic():
    with patch("builtins.input", side_effect=[username, email]), patch(
        "cves.management.commands.create_operator.getpass", return_value=password
    ):
        call_command("create_operator")
    user = get_user_model().objects.get(username=username)
    assert EmailAddress.objects.filter(user=user, verified=True, primary=True).exists()
    organization = Organization.objects.create(name=username)
    Membership.objects.create(user=user, organization=organization, role=Membership.OWNER, date_joined=now())
    Project.objects.create(organization=organization, name="windows",
                           subscriptions={"vendors":["microsoft"], "products":[]})
    client = Client(HTTP_HOST=urlsplit(settings.WEB_BASE_URL).netloc)
    assert client.login(username=username, password=password)
    for path in ("/", "/company/", "/company/compare/", "/company/kev/", "/settings/profile/",
                 "/settings/password/", "/settings/password/change/", "/admin/"):
        response = client.get(path, secure=True)
        assert response.status_code == 200, (path, response.status_code)
        assert b"/nightwatch/theme.js" in response.content, path
        assert b"Nightwatch" in response.content, path
        assert b"password/reset/" not in response.content, path
        print("OK", path)
    assert client.get("/settings/password/reset/", secure=True).status_code == 404
    transaction.set_rollback(True)
assert not get_user_model().objects.filter(username=username).exists()
print("Private checks passed and test data rolled back")
