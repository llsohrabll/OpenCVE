from django.conf import settings
from django.db import models

from opencve.models import BaseModel


class AIEndpoint(BaseModel):
    organization = models.OneToOneField("organizations.Organization", on_delete=models.CASCADE)
    name = models.CharField(max_length=80)
    domain = models.CharField(max_length=253, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    port = models.PositiveIntegerField(default=443)
    path = models.CharField(max_length=160, default="/v1")
    model = models.CharField(max_length=150)
    response_model = models.CharField(max_length=150, blank=True, default="")
    reasoning_effort = models.CharField(
        max_length=6, blank=True, default="",
        choices=[("", "Provider default"), ("none", "None"), ("low", "Low"), ("medium", "Medium"), ("high", "High")],
    )
    seconds = models.PositiveSmallIntegerField(default=30)
    daily_limit = models.PositiveSmallIntegerField(default=25)
    credential = models.TextField(blank=True)
    pending = models.TextField(blank=True)
    rotated_at = models.DateTimeField(null=True)
    revision = models.PositiveIntegerField(default=1)
    verified = models.CharField(max_length=64, blank=True)
    enabled = models.BooleanField(default=False)
    prompt_version = models.PositiveIntegerField(default=1)
    failures = models.PositiveIntegerField(default=0)
    recover_at = models.DateTimeField(null=True)

    @property
    def authority(self):
        host = self.domain or self.ip or ""
        return f"[{host}]:{self.port}" if ":" in host else f"{host}:{self.port}"

    @property
    def url(self):
        return f"https://{self.authority}{self.path}/chat/completions"


class AIPrompt(BaseModel):
    endpoint = models.ForeignKey(AIEndpoint, on_delete=models.CASCADE, related_name="prompts")
    version = models.PositiveIntegerField()
    text = models.TextField()
    reason = models.CharField(max_length=240)
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["endpoint", "version"], name="ai_prompt_version")]


class AIRun(BaseModel):
    class State(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        OK = "ok", "Passed"
        FAILED = "failed", "Failed"
        HELD = "held", "Held"
        CANCELED = "canceled", "Canceled"

    class Kind(models.TextChoices):
        CHECK = "check", "Check connectivity"
        SAMPLE = "sample", "Synthetic sample"
        RECOVERY = "recovery", "Recovery check"
        PREVIEW = "preview", "Private preview"
        CONFIG = "config", "Settings"

    endpoint = models.ForeignKey(AIEndpoint, on_delete=models.CASCADE, related_name="runs")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    kind = models.CharField(max_length=12, choices=Kind.choices)
    state = models.CharField(max_length=12, choices=State.choices, default=State.QUEUED)
    revision = models.PositiveIntegerField()
    prompt_version = models.PositiveIntegerField()
    signature = models.CharField(max_length=64, blank=True)
    steps = models.JSONField(default=list)
    note = models.CharField(max_length=180, blank=True)
    elapsed_ms = models.PositiveIntegerField(null=True)
    project = models.ForeignKey("projects.Project", null=True, on_delete=models.SET_NULL)
    cve_id = models.CharField(max_length=20, blank=True)
    evidence_hash = models.CharField(max_length=64, blank=True)
    policy_revision = models.PositiveIntegerField(null=True)
    draft = models.JSONField(default=dict)
    origin = models.CharField(max_length=12, default="manual")
    material_hash = models.CharField(max_length=64, blank=True, db_index=True)
    usage = models.JSONField(default=dict, blank=True)
    finished_at = models.DateTimeField(null=True)

    class Meta:
        indexes = [models.Index(fields=["endpoint", "-created_at"], name="ai_recent_runs")]
        constraints = [
            models.UniqueConstraint(fields=["endpoint"], condition=models.Q(state__in=["queued", "running"]),
                                    name="ai_one_active_call")
        ]


class AIDraftRule(BaseModel):
    """Explicit, revocable consent for one selection policy and endpoint revision."""
    endpoint = models.ForeignKey(AIEndpoint, on_delete=models.CASCADE, related_name="draft_rules")
    project = models.OneToOneField("projects.Project", on_delete=models.CASCADE, related_name="draft_rule")
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    enabled = models.BooleanField(default=False)
    automation_only = models.BooleanField(default=False)
    binding = models.CharField(max_length=64)
    starts = models.DateTimeField()
    scanned = models.DateTimeField(null=True)
    note = models.CharField(max_length=200, blank=True)


class AIDraftMatch(BaseModel):
    """A project association, without model inputs, user data or destination details."""
    rule = models.ForeignKey(AIDraftRule, on_delete=models.CASCADE, related_name="matches")
    cve_id = models.CharField(max_length=20)
    event = models.DateTimeField()
    rank = models.PositiveSmallIntegerField(default=0)
    state = models.CharField(max_length=12, default="waiting")
    note = models.CharField(max_length=180, blank=True)
    deferred_until = models.DateTimeField(null=True)
    run = models.OneToOneField(AIRun, on_delete=models.SET_NULL, null=True, related_name="draft_match")

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["rule", "cve_id", "event"], name="ai_distinct_match"),
        ]
        indexes = [models.Index(fields=["state", "deferred_until"], name="ai_match_backlog")]
