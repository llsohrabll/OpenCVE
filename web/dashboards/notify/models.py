import uuid

from django.conf import settings
from django.db import models
from django.utils.timezone import now

from opencve.models import BaseModel

USER = settings.AUTH_USER_MODEL
PROVIDERS = {"smtp": "Email · SMTP", "telegram": "Telegram", "bale": "Bale · بله",
             "element": "Element · Matrix"}
MODES = {"review": "Approved AI summaries", "instant": "Immediate factual alerts",
         "daily": "Daily factual digest", "smart": "Intelligent automation"}
PRIORITIES = {"any": "All eligible CVEs", "urgent": "Critical or KEV", "critical": "Critical", "kev": "CISA KEV"}
KINDS = {"stable": "Stable AI alert", "auto_email": "Automatic AI email", "followup": "Official fix follow-up",
         "retraction": "Official fix correction", "correction": "Withdrawal correction", "instant": "Immediate facts",
         "daily": "Daily facts", "weekly": "Weekly facts", "patch": "Patch notice", "review": "Reviewed AI alert",
         "check": "Connection check", "verify": "Recipient verification", "scan": "Selection scan",
         "room": "Room check", "join": "Room invitation"}
STATES = {"queued": "Queued", "working": "Sending", "accepted": "Accepted", "failed": "Failed",
          "uncertain": "Uncertain", "held": "Held", "canceled": "Canceled", "ok": "Passed",
          "rejected": "Rejected", "edited": "Edited"}


class Channel(BaseModel):
    organization = models.ForeignKey("organizations.Organization", on_delete=models.CASCADE)
    name = models.CharField(max_length=64)
    provider = models.CharField(max_length=12, choices=PROVIDERS)
    config = models.JSONField(default=dict)
    credential = models.TextField(blank=True)
    identity = models.CharField(max_length=128, blank=True)
    revision = models.PositiveIntegerField(default=1)
    paused = models.BooleanField(default=False)
    health = models.CharField(max_length=18, default="untested")
    detail = models.CharField(max_length=180, blank=True)
    checked = models.DateTimeField(null=True)
    success = models.DateTimeField(null=True)
    next_check = models.DateTimeField(null=True)
    latency = models.PositiveIntegerField(null=True)
    available_at = models.DateTimeField(default=now)
    operator = models.ForeignKey(USER, on_delete=models.SET_NULL, null=True, related_name="+")

    class Meta:
        constraints = [models.UniqueConstraint(fields=["organization", "name"], name="notice_profile_name")]

    def __str__(self):
        return self.name


class Recipient(BaseModel):
    channel = models.ForeignKey(Channel, on_delete=models.CASCADE, related_name="recipients")
    alias = models.CharField(max_length=64)
    address = models.CharField(max_length=255)
    canonical = models.CharField(max_length=255, blank=True)
    projects = models.ManyToManyField("projects.Project", related_name="+")
    revision = models.PositiveIntegerField(default=1)
    verified = models.DateTimeField(null=True)
    enabled = models.BooleanField(default=False)
    challenge = models.CharField(max_length=64, blank=True)
    expires = models.DateTimeField(null=True)
    failures = models.PositiveSmallIntegerField(default=0)
    last_sent = models.DateTimeField(null=True)

    @property
    def masked(self):
        value = self.canonical or self.address
        if self.channel.provider == "smtp":
            return value[:1] + "•••@" + value.rsplit("@", 1)[-1]
        if self.channel.provider == "element":
            return value[:5] + "•••"
        return "•••" + value[-4:] if len(value) > 4 else "•••"

    def __str__(self):
        return f"{self.alias} · {self.channel.name} · {self.masked}"

    class Meta:
        constraints = [models.UniqueConstraint(fields=["channel", "alias"], name="notice_recipient_alias")]


class NoticeRoute(BaseModel):
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE)
    recipient = models.ForeignKey(Recipient, on_delete=models.CASCADE, related_name="routes")
    owner = models.ForeignKey(USER, on_delete=models.SET_NULL, null=True, related_name="+")
    reviewer = models.ForeignKey(USER, on_delete=models.SET_NULL, null=True, related_name="+")
    mode = models.CharField(max_length=12, choices=MODES, default="review")
    priority = models.CharField(max_length=10, choices=PRIORITIES, default="any")
    timezone = models.CharField(max_length=64, default="Asia/Tehran")
    daily_at = models.TimeField(default="08:30")
    quiet_start = models.TimeField(null=True, blank=True)
    quiet_end = models.TimeField(null=True, blank=True)
    active = models.BooleanField(default=False)
    revision = models.PositiveIntegerField(default=1)
    policy_revision = models.PositiveIntegerField()
    starts = models.DateTimeField(default=now)
    scanned = models.DateTimeField(null=True)
    automation = models.JSONField(default=dict, blank=True)
    backup = models.ForeignKey(USER, on_delete=models.SET_NULL, null=True, related_name="+")

    class Meta:
        constraints = [models.UniqueConstraint(fields=["project", "recipient", "mode"], name="notice_route_unique")]


class AutomationMatch(BaseModel):
    """A local policy decision. Never store model inputs or addresses here."""
    route = models.ForeignKey(NoticeRoute, on_delete=models.CASCADE, related_name="decisions")
    revision = models.PositiveIntegerField()
    cve_id = models.CharField(max_length=20)
    event = models.DateTimeField()
    action = models.CharField(max_length=16)
    reason = models.CharField(max_length=120)
    evidence = models.CharField(max_length=64)
    state = models.CharField(max_length=16, default="waiting")
    note = models.CharField(max_length=180, blank=True)

    def get_action_label(self):
        from .smart import ACTIONS
        return ACTIONS.get(self.action, "Patch notice")

    class Meta:
        constraints = [models.UniqueConstraint(fields=["route", "revision", "cve_id", "event"],
                                                name="smart_route_event")]
        indexes = [models.Index(fields=["route", "state", "event"], name="smart_waiting")]


class FollowUp(BaseModel):
    """One decision about fixes confirmed after an alert. Public publisher facts only."""
    route = models.ForeignKey(NoticeRoute, on_delete=models.CASCADE, related_name="followups")
    revision = models.PositiveIntegerField()
    cve_id = models.CharField(max_length=20)
    kind = models.CharField(max_length=16)
    key = models.CharField(max_length=64)
    event = models.DateTimeField()
    items = models.JSONField(default=list)
    state = models.CharField(max_length=16, default="waiting")
    reason = models.CharField(max_length=120)

    def get_state_label(self):
        delivery = next(iter(sorted(self.deliveries.all(), key=lambda d: d.created_at, reverse=True)), None)
        if self.state == "queued" and delivery:
            return delivery.get_state_display()
        return {"waiting": "Waiting", "dashboard": "Dashboard only", "superseded": "Replaced"}.get(
            self.state, self.state.capitalize())

    class Meta:
        constraints = [models.UniqueConstraint(fields=["route", "revision", "key"], name="followup_route_key")]
        indexes = [models.Index(fields=["route", "state", "event"], name="followup_recent")]


class NoticeReview(BaseModel):
    run = models.ForeignKey("dashboards.AIRun", on_delete=models.CASCADE)
    route = models.ForeignKey(NoticeRoute, on_delete=models.CASCADE)
    author = models.ForeignKey(USER, on_delete=models.SET_NULL, null=True, related_name="+")
    version = models.PositiveIntegerField()
    reason = models.CharField(max_length=240)
    content = models.JSONField(default=dict)
    state = models.CharField(max_length=12, choices=STATES)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["run", "route", "version"], name="notice_review_version")]


class Dispatch(BaseModel):
    channel = models.ForeignKey(Channel, on_delete=models.CASCADE, related_name="dispatches")
    recipient = models.ForeignKey(Recipient, on_delete=models.CASCADE, null=True)
    route = models.ForeignKey(NoticeRoute, on_delete=models.CASCADE, null=True)
    actor = models.ForeignKey(USER, on_delete=models.SET_NULL, null=True, related_name="+")
    review = models.ForeignKey(NoticeReview, on_delete=models.CASCADE, null=True)
    kind = models.CharField(max_length=16)
    state = models.CharField(max_length=14, choices=STATES, default="queued")
    due = models.DateTimeField(default=now, db_index=True)
    cve_id = models.CharField(max_length=20, blank=True, db_index=True)
    unique_key = models.CharField(max_length=64, unique=True, null=True)
    evidence_hash = models.CharField(max_length=64, blank=True)
    decision = models.ForeignKey(AutomationMatch, on_delete=models.SET_NULL, null=True, related_name="deliveries")
    followup = models.ForeignKey(FollowUp, on_delete=models.SET_NULL, null=True, related_name="deliveries")
    fixes = models.JSONField(default=list)
    approved_hash = models.CharField(max_length=64, blank=True)
    # Frozen text of a stable alert, with no address. Other kinds are built when they are sent.
    payload = models.JSONField(default=dict, blank=True)
    # What a homeserver accepted, kept apart from the room address. Contains no text and no secret.
    receipt = models.JSONField(default=dict, blank=True)
    matched_keys = models.JSONField(default=list)
    versions = models.JSONField(default=list)
    note = models.CharField(max_length=200, blank=True)
    attempts = models.PositiveSmallIntegerField(default=0)
    batch = models.UUIDField(null=True)
    message_id = models.UUIDField(null=True, db_index=True)
    event_at = models.DateTimeField(null=True)
    imported_at = models.DateTimeField(null=True)
    quiet_until = models.DateTimeField(null=True)
    submitted = models.DateTimeField(null=True)
    finished = models.DateTimeField(null=True)

    def get_kind_label(self):
        return KINDS.get(self.kind, self.kind)

    class Meta:
        indexes = [models.Index(fields=["state", "due"], name="dispatch_pending")]


class NoticeAttempt(BaseModel):
    dispatch = models.ForeignKey(Dispatch, on_delete=models.CASCADE, related_name="history")
    state = models.CharField(max_length=14, choices=STATES)
    detail = models.CharField(max_length=200)


class MatrixSender(BaseModel):
    """The one session that may send for a connection. Its secrets stay on the worker's own volume."""
    channel = models.OneToOneField(Channel, on_delete=models.CASCADE, related_name="sender")
    store = models.UUIDField(default=uuid.uuid4)
    uses = models.PositiveBigIntegerField(default=0)
    device = models.CharField(max_length=128, blank=True)
    fingerprint = models.CharField(max_length=64, blank=True)
    master = models.CharField(max_length=64, blank=True)
    trusted = models.DateTimeField(null=True)
    synced = models.DateTimeField(null=True)
    api = models.CharField(max_length=20, blank=True)

    @property
    def session_key(self):
        """Grouped the way Element shows it, so two people can compare it."""
        return " ".join(self.fingerprint[i:i+4] for i in range(0, len(self.fingerprint), 4))


class MatrixRoom(BaseModel):
    """What the sender sees in one room, and exactly which audience a person approved."""
    recipient = models.OneToOneField(Recipient, on_delete=models.CASCADE, related_name="room")
    facts = models.JSONField(default=dict)
    issues = models.JSONField(default=list)
    roster = models.TextField(blank=True)
    audience = models.CharField(max_length=64, blank=True)
    checked = models.DateTimeField(null=True)
    approved = models.CharField(max_length=64, blank=True)
    approver = models.ForeignKey(USER, on_delete=models.SET_NULL, null=True, related_name="+")
    approved_at = models.DateTimeField(null=True)
    review_by = models.DateField(null=True)
    verified_for = models.CharField(max_length=64, blank=True)
    reason = models.CharField(max_length=200, blank=True)
    quiet = models.BooleanField(default=False)
    clients = models.JSONField(default=list)


class Suppression(BaseModel):
    organization = models.ForeignKey("organizations.Organization", on_delete=models.CASCADE)
    fingerprint = models.CharField(max_length=64, unique=True)


class NoticePulse(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    seen = models.DateTimeField(default=now)


def same_destination(t):
    """Everything sent to this exact mailbox, chat or room inside the organization. Room IDs are case-sensitive."""
    exact = "canonical" if t.channel.provider == "element" else "canonical__iexact"
    return {"recipient__" + exact: t.canonical, "recipient__channel__provider": t.channel.provider,
            "recipient__channel__organization_id": t.channel.organization_id}
