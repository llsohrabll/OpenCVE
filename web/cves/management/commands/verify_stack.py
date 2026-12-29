"""Read-only public checks with no assumptions about installed data."""
from urllib.parse import urlsplit
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.test import Client
from django.urls import resolve, Resolver404


class Command(BaseCommand):
    def handle(self, *args, **options):
        host = urlsplit(settings.WEB_BASE_URL).netloc
        client = Client(HTTP_HOST=host)
        checks = [
            ("/", 200, b"Vulnerability feed"),
            ("/overview/?scope=linux", 200, b"Technology ecosystems"),
            ("/overview/?scope=web&order=epss", 200, b"Exploitation likelihood"),
            ("/overview/?scope=services&level=urgent", 200, b"Top weaknesses"),
            ("/overview/?period=custom&unit=hours&amount=6&term=Windows", 200, b"ts-filter"),
            ("/overview/?period=custom&unit=days&amount=91", 400, b"Check your filters"),
            ("/overview/?term=%3Cinvalid%3E", 400, b"Check your filters"),
            ("/cve/?catalog=1", 200, b"nw-catalog"),
            ("/login/", 200, b"nw-login"),
            ("/settings/login/", 200, b"nw-login"),
            ("/company/", 302, b""),
            ("/api/v2/docs/", 403, b""),
            ("/api/v2/docs/?script=", 403, b""),
            ("/api/v2/schema/", 403, b""),
        ]
        for path, code, marker in checks:
            response = client.get(path, secure=True)
            if response.status_code != code or marker not in response.content:
                raise CommandError(f"Check failed for {path} (HTTP {response.status_code})")
            if code == 200 and (b"Nightwatch" not in response.content or
                                b"/nightwatch/theme.js" not in response.content or
                                b"password/reset/" in response.content):
                raise CommandError(f"Unexpected theme or recovery link on {path}")
        for path in ("/metrics", "/hijack/", "/__debug__/"):
            try:
                resolve(path)
            except Resolver404:
                continue
            raise CommandError(f"Disabled production route is mounted at {path}")
        for suffix in ("", "done/", "key/1-sample/", "key/done/"):
            try:
                resolve("/settings/password/reset/" + suffix)
            except Resolver404:
                continue
            raise CommandError("Password recovery is reachable")
        self.stdout.write("Nightwatch public pages, filters, account routes and access checks passed")
