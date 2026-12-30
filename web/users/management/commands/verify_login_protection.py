"""Deployment and local health probe for browser sign-in. Never admits a user."""

from django.core.management.base import BaseCommand, CommandError

from users.challenge_media import check_resources
from users.login_protection import policy


def snapshot():
    status = policy.readiness()
    try:
        check_resources()
        status["renderer"] = True
    except Exception:
        status.update(renderer=False, ready=False)
    return status


class Command(BaseCommand):
    help = "Check local challenge media, verifier configuration and shared state."

    def handle(self, *args, **options):
        status = snapshot()
        if not status["ready"]:
            raise CommandError("Sign-in protection unavailable. Check the key, media, clock and database.")
        self.stdout.write("Offline sign-in resources and shared admission store ready.")
