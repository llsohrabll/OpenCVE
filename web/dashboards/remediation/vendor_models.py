"""Official public bulletins are separate from private observation evidence."""
from django.db import models
from django.utils import timezone


class VendorFeed(models.Model):
    # One independently refreshable vendor document. No arbitrary URLs.
    key = models.CharField(max_length=160, unique=True)
    source = models.CharField(max_length=12, db_index=True)
    enabled = models.BooleanField(default=True)
    checked = models.DateTimeField(null=True)
    attempted = models.DateTimeField(null=True)
    error = models.CharField(max_length=50, blank=True)
    etag = models.CharField(max_length=240, blank=True)
    lease = models.UUIDField(null=True)
    lease_until = models.DateTimeField(null=True)
    current = models.ForeignKey("VendorRevision", null=True, on_delete=models.PROTECT,
                                related_name="current_for")


class VendorRevision(models.Model):
    feed = models.ForeignKey(VendorFeed, on_delete=models.CASCADE)
    digest = models.CharField(max_length=64)
    payload_sha256 = models.CharField(max_length=64)
    retrieved = models.DateTimeField(default=timezone.now)
    published = models.DateTimeField(null=True)
    url = models.URLField(max_length=600)
    total = models.PositiveIntegerField()
    previous = models.ForeignKey("self", null=True, on_delete=models.PROTECT)


class OfficialPatch(models.Model):
    revision = models.ForeignKey(VendorRevision, on_delete=models.CASCADE)
    cve = models.CharField(max_length=32, db_index=True)
    identity = models.CharField(max_length=240, db_index=True)
    product = models.CharField(max_length=380)
    product_key = models.CharField(max_length=380, db_index=True)
    vendor = models.CharField(max_length=64)
    branch = models.CharField(max_length=380)
    fixed = models.CharField(max_length=240, blank=True)
    kb = models.CharField(max_length=48, blank=True, db_index=True)
    advisory = models.CharField(max_length=180)
    url = models.URLField(max_length=1500)
    action = models.CharField(max_length=24)
    restart = models.BooleanField(null=True)
    note = models.TextField(blank=True)
    extra = models.JSONField(default=dict)
    fingerprint = models.CharField(max_length=64)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["revision", "fingerprint"],
                                               name="official_patch_fingerprint")]


class PatchCollector(models.Model):
    """Operator-enrolled, project-specific public keys. Private keys stay off-server."""
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE)
    organization = models.ForeignKey("organizations.Organization", on_delete=models.CASCADE)
    key_id = models.CharField(max_length=64, unique=True)
    public_key = models.BinaryField()
    enrolled = models.DateTimeField(default=timezone.now)
    revoked = models.DateTimeField(null=True)


class PatchObservation(models.Model):
    collector = models.ForeignKey(PatchCollector, on_delete=models.PROTECT)
    asset = models.ForeignKey("dashboards.Asset", on_delete=models.CASCADE)
    sequence = models.PositiveBigIntegerField()
    collected = models.DateTimeField()
    received = models.DateTimeField(default=timezone.now)
    snapshot = models.CharField(max_length=64)
    installed = models.CharField(max_length=240)
    active = models.CharField(max_length=240, blank=True)
    kbs = models.JSONField(default=list)
    proof = models.JSONField()
    digest = models.CharField(max_length=64)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["collector", "asset", "sequence"],
                                               name="patch_collector_asset_sequence")]
        indexes = [models.Index(fields=["asset", "-collected"], name="patch_last_collection")]
