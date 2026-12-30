from allauth.account.signals import email_confirmed
from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.dispatch import receiver
from users.login_protection import policy
from organizations.models import Membership


@receiver(email_confirmed)
def handle_email_confirmed(request, email_address, **kwargs):
    """
    Handle email confirmation and automatically link pending organization invitations.
    """
    user = email_address.user

    # Find all pending memberships with matching email
    pending_memberships = Membership.objects.filter(
        email=user.email,
        user__isnull=True,
    )

    # Link all pending memberships to the user
    for membership in pending_memberships:
        membership.user = user
        membership.email = None
        membership.save()


@receiver(user_logged_in)
def finish_local_login(request, user, **kwargs):
    if request is None:
        return
    pending = request.session.pop("nw_password_pending", None)
    if pending == str(user.pk):
        policy.complete(user, request)
    else:
        policy.revoke(request)


@receiver(user_logged_out)
def retire_local_login(request, **kwargs):
    if request is not None:
        try:
            policy.revoke(request)
        except policy.Denied:
            # Logout must always retire the session even during a store outage.
            pass
