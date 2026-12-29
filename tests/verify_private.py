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
from projects.models import Automation, Notification, Project
from projects.services.defaults import DEFAULT_PROJECTS, create_default_projects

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
    client = Client(HTTP_HOST=urlsplit(settings.WEB_BASE_URL).netloc)
    assert client.login(username=username, password=password)
    # A new owner can finish onboarding even before the initial feed sync.
    starter_org = username + "-new"
    response = client.post("/onboarding/", {
        "organization": starter_org, "project": "MyProject", "selected_subscriptions": "[]",
    }, secure=True)
    assert response.status_code == 302, response.status_code
    starter = Organization.objects.get(name=starter_org)
    assert set(starter.projects.values_list("name", flat=True)) == {"MyProject", "Vendors", "Products"}
    vendors = starter.projects.get(name="Vendors")
    products = starter.projects.get(name="Products")
    assert not vendors.subscriptions["products"] and not products.subscriptions["vendors"]
    assert {"microsoft", "linux", "cisco"} <= set(vendors.subscriptions["vendors"])
    keys = products.subscriptions["products"]
    assert {"microsoft$PRODUCT$internet_information_services", "facebook$PRODUCT$react",
            "php$PRODUCT$php", "linux$PRODUCT$linux_kernel"} <= set(keys)
    assert len(keys) == len(set(keys))
    assert not Notification.objects.filter(project__organization=starter).exists()
    assert not Automation.objects.filter(project__organization=starter).exists()
    for project in (products, vendors):
        path = project.get_absolute_url() + "/subscriptions"
        response = client.get(path, secure=True)
        assert response.status_code == 200 and b"$PRODUCT$" not in response.content, path
        if project == products:
            assert all(label in response.content for label in (b"IIS", b"React", b"PHP"))

    # Organizations added later receive both defaults too.
    another = username + "-extra"
    assert client.post("/org/add", {"name": another}, secure=True).status_code == 302
    assert set(Organization.objects.get(name=another).projects.values_list(
        "name", flat=True
    )) == set(DEFAULT_PROJECTS)

    organization = Organization.objects.create(name=username)
    Membership.objects.create(user=user, organization=organization, role=Membership.OWNER, date_joined=now())
    Project.objects.create(organization=organization, name="windows",
                           subscriptions={"vendors":["microsoft"], "products":[]})
    # Backfill skips an existing, customized project even if its case differs.
    custom = Project.objects.create(organization=organization, name="vendors", active=False)
    projects_path = f"/org/{username}/projects/"
    defaults_path = projects_path + "add/defaults"
    assert b"Add Products with subscriptions" in client.get(projects_path, secure=True).content
    assert client.get(defaults_path, secure=True).status_code == 405
    assert client.post(defaults_path, secure=True).status_code == 302
    custom.refresh_from_db()
    assert not custom.active and custom.subscriptions_count == 0
    assert organization.projects.count() == 3
    assert create_default_projects(organization) == []
    assert b"add/defaults" not in client.get(projects_path, secure=True).content
    member = get_user_model().objects.create_user(username=username + "-member")
    Membership.objects.create(user=member, organization=organization,
                              role=Membership.MEMBER, date_joined=now())
    restricted = Client(HTTP_HOST=urlsplit(settings.WEB_BASE_URL).netloc)
    restricted.force_login(member)
    organization.projects.get(name="Products").delete()
    assert restricted.post(defaults_path, secure=True).status_code in (302, 403)
    assert not organization.projects.filter(name="Products").exists()
    print("Default projects, subscriptions, existing projects and access checks passed")
    for path in ("/", "/company/", "/company/compare/", "/company/kev/", "/settings/profile/",
                 "/settings/password/", "/settings/password/change/", "/admin/"):
        response = client.get(path, secure=True)
        assert response.status_code == 200, (path, response.status_code)
        assert b"/nightwatch/theme.js" in response.content, path
        assert b"Nightwatch" in response.content, path
        assert b"password/reset/" not in response.content, path
        print("OK", path)
    assert client.get("/settings/password/reset/", secure=True).status_code == 404
    # The monitor uses an isolated SQLite volume. No test may write live incidents.
    import os
    import tempfile
    import time
    from monitoring import store
    from monitoring.pipeline import task_status
    with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"HEALTH_DIR": folder}):
        stamp = int(time.time())
        path = "/admin/system-health/"
        host = urlsplit(settings.WEB_BASE_URL).netloc
        anonymous = Client(HTTP_HOST=host)
        assert anonymous.get(path, secure=True).status_code in (302, 403)
        assert restricted.get(path, secure=True).status_code in (302, 403)
        member.is_staff = True
        member.save()
        assert restricted.get(path, secure=True).status_code == 403
        assert path.encode() in client.get("/admin/", secure=True).content
        assert path.encode() in client.get("/", secure=True).content
        assert path.encode() not in anonymous.get("/overview/", secure=True).content
        assert b"Monitoring data unavailable" in client.get(path, secure=True).content
        dag = dict(due=stamp+60, is_paused=False, is_draining=False, is_active=True, has_import_errors=False)
        assert task_status("process", {}, dict(dag, is_draining=True), stamp, True)["level"] == "warning"
        assert task_status("cwe", {}, dag, stamp, True)["level"] == "unknown"
        assert task_status("process", {"state":"success","interval": stamp-5*3600}, dag, stamp, True)["level"] == "critical"
        issue = store.check("Storage", "critical", "3 GiB free", "Review storage", ts=stamp)
        state = {"resources":{"disk_42":dict(issue,labels=["OS"],value="3 GiB",percent=92)},
                 "tasks":{"process":task_status("process",{"state":"success","interval":stamp-60},dag,stamp,True)}}
        with store.database(create=True) as db:
            store.save(db, stamp, state, {"cpu": 38}, {"disk_42":issue})
        with patch("monitoring.runner.probe", side_effect=AssertionError("request ran a probe")):
            for tab in ("overview","sources","services","incidents"):
                response = client.get(path+"?tab="+tab, secure=True)
                assert response.status_code == 200 and b"3 GiB free" in response.content
                assert "no-store" in response.headers["Cache-Control"]
            for span in ("1h","24h","7d"):
                assert client.get(path+"?range="+span,secure=True).status_code == 200
        assert client.get(path+"?range=no",secure=True).status_code==400
        csrf = Client(HTTP_HOST=host,enforce_csrf_checks=True)
        csrf.force_login(user)
        assert csrf.post(path, {"id":"1","action":"ack"},secure=True).status_code==403
        assert restricted.post(path, {"id":"1","action":"ack"},secure=True).status_code==403
        assert client.post(path, {"id":"1","action":"ack"},secure=True).status_code==302
        assert b"Acknowledged by" in client.get(path+"?tab=incidents",secure=True).content
        assert client.post(path, {"id":"1","action":"mute"},secure=True).status_code==302
        assert client.post(path, {"id":"1","action":"resume"},secure=True).status_code==302
        assert client.post(path, {"id":"1","action":"delete"},secure=True).status_code==400
        with store.database() as db:
            db.execute("UPDATE state SET ts=?", (stamp-400,))
        assert b"Health samples are stale" in client.get(path, secure=True).content
        with patch.dict(os.environ, {"HEALTH_PAGE":"false"}):
            assert client.get(path, secure=True).status_code==404
            assert path.encode() not in client.get("/admin/", secure=True).content
    print("System health permissions, incident actions, history and stale data passed")
    transaction.set_rollback(True)
assert not get_user_model().objects.filter(username=username).exists()
print("Private checks passed and test data rolled back")
