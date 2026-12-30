"""Private, transient records. These must stay out of admin and public APIs."""

from django.db import models


class LoginChallenge(models.Model):
    handle_hash = models.CharField(max_length=64, primary_key=True)
    session_hash = models.CharField(max_length=64)
    form_id = models.CharField(max_length=22)
    purpose = models.CharField(max_length=24)
    mode = models.CharField(max_length=16)
    verifier = models.CharField(max_length=64)
    issued_at = models.DateTimeField()
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        db_table = "nightwatch_login_challenges"
        constraints = [
            models.UniqueConstraint(
                fields=["session_hash", "form_id"], name="nw_login_one_per_form"
            )
        ]


class LoginWindow(models.Model):
    """One bounded rolling window and, for an account, one pending evaluation."""

    key = models.CharField(max_length=64, primary_key=True)
    events = models.JSONField(default=list)
    observed_at = models.DateTimeField()
    expires_at = models.DateTimeField(db_index=True)
    paused_until = models.DateTimeField(null=True)
    reservation_hash = models.CharField(max_length=64, default="")
    reserved_until = models.DateTimeField(null=True, db_index=True)

    class Meta:
        db_table = "nightwatch_login_windows"
