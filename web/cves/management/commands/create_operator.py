"""Create and confirm an explicitly requested local administrator interactively."""
from getpass import getpass
from django.contrib.auth import get_user_model, password_validation
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from allauth.account.models import EmailAddress


class Command(BaseCommand):
    @transaction.atomic
    def handle(self, *args, **kwargs):
        username = input("New administrator username: ").strip()
        address = input("Email address: ").strip()
        User = get_user_model()
        if not username or not address:
            raise CommandError("Both username and email address are required")
        if User.objects.filter(email__iexact=address).exists() or EmailAddress.objects.filter(email__iexact=address).exists():
            raise CommandError("That email address is already associated with a user")
        user = User(username=username, email=address, is_staff=True, is_superuser=True)
        try:
            user.full_clean(exclude=["password"])
            password = getpass("Password: ")
            password_validation.validate_password(password, user)
        except ValidationError as exc:
            raise CommandError(" ".join(exc.messages)) from exc
        if not password or password != getpass("Repeat password: "):
            raise CommandError("Passwords must match")
        user.set_password(password)
        user.save()
        EmailAddress.objects.update_or_create(user=user, email=address,
                                              defaults={"verified":True, "primary":True})
        self.stdout.write("Administrator created and confirmed")
