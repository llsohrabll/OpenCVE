"""Private inventory. An asset belongs to one organization and one access project."""
from django.db import models

from opencve.models import BaseModel


class RuleSet(BaseModel):
    # A singleton, managed only by active staff superusers.
    name = models.CharField(max_length=16, default="public", unique=True)
    enabled = models.JSONField(default=list)
    editor = models.CharField(max_length=150)


class Policy(BaseModel):
    organization = models.OneToOneField("organizations.Organization", on_delete=models.CASCADE)
    urgent = models.PositiveIntegerField(default=2)
    high = models.PositiveIntegerField(default=7)
    routine = models.PositiveIntegerField(default=30)


class ImportBatch(BaseModel):
    organization = models.ForeignKey("organizations.Organization", on_delete=models.CASCADE)
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE)
    actor = models.ForeignKey("users.User", null=True, on_delete=models.SET_NULL)
    source = models.CharField(max_length=200)
    changes = models.JSONField(default=list)
    errors = models.JSONField(default=list)
    applied = models.DateTimeField(null=True)
    undone = models.DateTimeField(null=True)
    reversed_by = models.CharField(max_length=150, blank=True)


class Asset(BaseModel):
    organization = models.ForeignKey("organizations.Organization", on_delete=models.CASCADE)
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE)
    code = models.CharField(max_length=120)
    data = models.JSONField()
    active = models.BooleanField(default=True)
    # Incremental cursor (updated_at, id). Replaced whenever the inventory changes.
    cursor = models.JSONField(default=dict)
    scanned = models.DateTimeField(null=True)
    checked = models.DateTimeField(null=True)
    error = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["organization","code"], name="asset_org_code")]


class Finding(BaseModel):
    asset = models.ForeignKey(Asset, related_name="findings", on_delete=models.CASCADE)
    cve = models.ForeignKey("cves.Cve", on_delete=models.CASCADE)
    active = models.BooleanField(default=True)
    evidence = models.JSONField()
    decision = models.CharField(max_length=16, blank=True)
    reviewer = models.CharField(max_length=150, blank=True)
    reviewed = models.DateTimeField(null=True)
    priority = models.PositiveSmallIntegerField(default=3)
    reasons = models.JSONField(default=list)
    status = models.CharField(max_length=32, default="to_evaluate")
    owner = models.ForeignKey("users.User", null=True, on_delete=models.SET_NULL)
    assigned = models.DateTimeField(null=True)
    due = models.DateField()
    resolved = models.DateTimeField(null=True)
    review_on = models.DateField(null=True)
    escalated = models.DateTimeField(null=True)

    @property
    def certainty(self):
        return self.decision or self.evidence["result"]

    class Meta:
        constraints = [models.UniqueConstraint(fields=["asset","cve"], name="asset_cve_once")]
        indexes = [models.Index(fields=["asset","active","due"],name="triage_by_due")]


class Event(BaseModel):
    finding = models.ForeignKey(Finding, related_name="events", on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    action = models.CharField(max_length=50)
    detail = models.TextField()
    snapshot = models.JSONField(default=dict)
