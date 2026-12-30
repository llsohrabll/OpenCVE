"""Tenant-scoped records for the local advisory replay connector."""
from django.db import models
from django.db.models import F

from authorization.querysets import accessible_projects
from opencve.models import BaseModel


class AdvisoryPartition(BaseModel):
    # A project's organization can never be used to re-home an existing license.
    organization = models.ForeignKey("organizations.Organization", on_delete=models.CASCADE)
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE)
    source = models.CharField(max_length=80)
    scope = models.CharField(max_length=120)
    enabled = models.BooleanField(default=False)
    paused = models.BooleanField(default=False)
    cursor = models.CharField(max_length=128, blank=True)
    complete_at = models.DateTimeField(null=True)
    complete_scope = models.CharField(max_length=120, blank=True)
    incident = models.CharField(max_length=64, blank=True)
    missing = models.JSONField(default=list)
    fence = models.PositiveBigIntegerField(default=0)
    lease_until = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project", "source", "scope"], name="advisory_partition_key"
            )
        ]

    @classmethod
    def visible(cls, user, organization):
        if not getattr(user, "is_active", False) or organization is None:
            return cls.objects.none()
        return cls.objects.filter(
            organization=organization,
            project__organization=F("organization"),
            project__in=accessible_projects(user, organization).filter(active=True),
        )


class AdvisoryRun(BaseModel):
    partition = models.ForeignKey(AdvisoryPartition, on_delete=models.CASCADE)
    fence = models.PositiveBigIntegerField()
    scope = models.CharField(max_length=120)
    input_cursor = models.CharField(max_length=128, blank=True)
    next_page = models.PositiveIntegerField(default=1)
    staged = models.JSONField(default=dict)
    state = models.CharField(max_length=20, default="staging")
    reason = models.CharField(max_length=64, blank=True)
    output_cursor = models.CharField(max_length=128, blank=True)
    count = models.PositiveIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["partition", "fence"], name="advisory_run_fence")
        ]


class AdvisoryRevision(BaseModel):
    partition = models.ForeignKey(AdvisoryPartition, on_delete=models.CASCADE)
    external_id = models.CharField(max_length=96)
    number = models.PositiveIntegerField()
    published = models.DateTimeField()
    digest = models.CharField(max_length=64)
    parser = models.CharField(max_length=40, default="relay-fixture-v1")
    statement = models.JSONField()
    previous = models.ForeignKey("self", on_delete=models.SET_NULL, null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["partition", "external_id", "number"], name="advisory_revision_key"
            )
        ]

    @classmethod
    def visible(cls, user, organization):
        return cls.objects.filter(partition__in=AdvisoryPartition.visible(user, organization))


class AdvisoryJob(BaseModel):
    """Single durable invalidation per revision. No recipient or outbound payload."""
    revision = models.OneToOneField(AdvisoryRevision, on_delete=models.CASCADE)
    scopes = models.JSONField()
    processed_at = models.DateTimeField(null=True, db_index=True)
    # The fixture consumer records which installations need reevaluation only.
    affected_assets = models.JSONField(default=list)


class AdvisoryCapability(BaseModel):
    """Coverage is exact to a project, product, model, branch and platform."""
    partition = models.ForeignKey(AdvisoryPartition, on_delete=models.CASCADE)
    product = models.CharField(max_length=120)
    model = models.CharField(max_length=120)
    branch = models.CharField(max_length=120)
    platform = models.CharField(max_length=120)
    level = models.PositiveSmallIntegerField(default=0)
    proof_source = models.CharField(max_length=120, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["partition", "product", "model", "branch", "platform"],
                name="advisory_capability_key",
            ),
            models.CheckConstraint(
                condition=models.Q(level__lte=4)
                & (~models.Q(level=4) | ~models.Q(proof_source="")),
                name="advisory_level_requires_proof",
            ),
        ]

    @classmethod
    def level_for(cls, user, organization, partition_id, *, product, model, branch, platform):
        if not all(s and s.strip() for s in (product, model, branch, platform)):
            return 0
        level = cls.objects.filter(
            partition__in=AdvisoryPartition.visible(user, organization).filter(
                pk=partition_id, enabled=True, paused=False
            ),
            product=product, model=model, branch=branch, platform=platform,
        ).values_list("level", flat=True).first()
        return level or 0
