from django.db import models
from opencve.models import BaseModel


class ModelRate(BaseModel):
    endpoint = models.ForeignKey("dashboards.AIEndpoint", on_delete=models.CASCADE)
    model = models.CharField(max_length=180)
    effective = models.DateField()
    currency = models.CharField(max_length=3)
    input_per_million = models.DecimalField(max_digits=15, decimal_places=6)
    output_per_million = models.DecimalField(max_digits=15, decimal_places=6)
    editor = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["endpoint","model","effective"], name="model_rate_date")]


class DeliveryDay(BaseModel):
    """Daily counts only. There are no recipients or CVE identifiers in this archive."""
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE)
    day = models.DateField()
    provider = models.CharField(max_length=12)
    totals = models.JSONField(default=dict)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["project","provider","day"],name="daily_delivery_counts")]


class ReviewAssignment(BaseModel):
    route = models.ForeignKey("dashboards.NoticeRoute", on_delete=models.CASCADE)
    revision = models.PositiveIntegerField()
    actor = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, related_name="+")
    reviewer = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, related_name="+")
    backup = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, related_name="+")


class ReportJob(BaseModel):
    """Short-lived private reports. Only the worker produces output."""
    organization = models.ForeignKey("organizations.Organization", on_delete=models.CASCADE)
    owner = models.ForeignKey("users.User", on_delete=models.CASCADE)
    cache_key = models.CharField(max_length=64, unique=True)
    params = models.JSONField()
    kind = models.CharField(max_length=4, default="html")
    source = models.ForeignKey("self", on_delete=models.CASCADE, null=True)
    state = models.CharField(max_length=12, default="queued", db_index=True)
    expires_at = models.DateTimeField(db_index=True)
    payload = models.BinaryField(default=bytes)
    count = models.PositiveIntegerField(default=0)
