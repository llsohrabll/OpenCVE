"""The web console and token-authenticated data API have separate credentials."""
from django.test import TestCase
from django.utils.timezone import now

from organizations.models import Membership, Organization, OrganizationAPIToken
from users.models import User


class ApiDocumentationTests(TestCase):
    paths = ("/api/v2/docs/", "/api/v2/docs/?script=", "/api/v2/schema/",
             "/api/v2/schema/?format=json")

    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(username="docs-reader")
        cls.org = Organization.objects.create(name="Docs")
        Membership.objects.create(
            user=cls.user, organization=cls.org, role=Membership.OWNER, date_joined=now()
        )

    def assert_private(self, path, status, **headers):
        response = self.client.get(path, secure=True, **headers)
        self.assertEqual(response.status_code, status)
        self.assertIn("private", response["Cache-Control"])
        self.assertIn("no-store", response["Cache-Control"])
        return response

    def test_guest_and_inactive_session(self):
        for path in self.paths:
            self.assert_private(path, 403)
        self.assertNotContains(self.client.get("/statistics", secure=True), "/api/v2/docs/")
        self.client.force_login(self.user)
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        for path in self.paths:
            self.assert_private(path, 403)

    def test_active_session_can_read_reference_but_still_needs_a_data_token(self):
        self.client.force_login(self.user)
        self.assertContains(self.client.get("/statistics", secure=True), "/api/v2/docs/")
        self.assert_private("/api/v2/docs/", 200)
        script = self.assert_private("/api/v2/docs/?script=", 200)
        self.assertContains(script, "/api/v2/schema/")
        schema = self.assert_private("/api/v2/schema/?format=json", 200)
        self.assertIn("/cves", schema.data["paths"])
        self.assertEqual(self.client.get("/api/v2/cves", secure=True).status_code, 401)

    def test_scoped_api_token_is_not_a_console_session(self):
        token = OrganizationAPIToken.create_token(
            self.org, "catalog-client", None, self.user, access_mode="read", scopes=["catalog:read"]
        )
        headers = {"HTTP_AUTHORIZATION": "Bearer " + token}
        for path in self.paths:
            self.assert_private(path, 403, **headers)
        self.assertEqual(self.client.get("/api/v2/cves", secure=True, **headers).status_code, 200)
