"""The build ID is independent of telemetry and behind the health page's access check."""
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.test import RequestFactory, SimpleTestCase
from django.urls import resolve, reverse

from monitoring import views


class HealthBuildIdentityTests(SimpleTestCase):
    def test_build_details_require_enabled_superuser_view(self):
        path = reverse("system_health")
        request = RequestFactory().get(path)
        request.resolver_match = resolve(path)
        request.user = get_user_model()(username="operator", is_active=True, is_staff=True)
        request.health_page_enabled = True
        digest = "f1" * 32
        with (
            patch.object(views, "installed_fingerprint", return_value=digest) as read,
            patch.object(views.admin.site, "each_context", return_value={}),
            patch.object(views, "database", side_effect=FileNotFoundError),
        ):
            with self.assertRaises(PermissionDenied):
                views.health(request)
            request.user.is_superuser = True
            request.health_page_enabled = False
            with self.assertRaises(Http404):
                views.health(request)
            read.assert_not_called()
            request.health_page_enabled = True
            response = views.health(request)
            self.assertContains(response, f"Nightwatch {views.RELEASE}")
            self.assertContains(response, digest)
            self.assertContains(response, "Monitoring data unavailable")
            read.return_value = None
            self.assertContains(views.health(request), "Build fingerprint unavailable")
