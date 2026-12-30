import django.db.models.deletion
import django.utils.timezone
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('dashboards', '0011_report_job'),
        ('organizations', '0012_alter_membership_role_acl'),
        ('projects', '0013_normalize_automation_conditions'),
    ]

    operations = [
        migrations.CreateModel(
            name='AdvisoryPartition',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('updated_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('source', models.CharField(max_length=80)),
                ('scope', models.CharField(max_length=120)),
                ('enabled', models.BooleanField(default=False)),
                ('paused', models.BooleanField(default=False)),
                ('cursor', models.CharField(blank=True, max_length=128)),
                ('complete_at', models.DateTimeField(null=True)),
                ('complete_scope', models.CharField(blank=True, max_length=120)),
                ('incident', models.CharField(blank=True, max_length=64)),
                ('missing', models.JSONField(default=list)),
                ('fence', models.PositiveBigIntegerField(default=0)),
                ('lease_until', models.DateTimeField(null=True)),
                ('organization', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='organizations.organization')),
                ('project', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='projects.project')),
            ],
        ),
        migrations.CreateModel(
            name='AdvisoryCapability',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('updated_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('product', models.CharField(max_length=120)),
                ('model', models.CharField(max_length=120)),
                ('branch', models.CharField(max_length=120)),
                ('platform', models.CharField(max_length=120)),
                ('level', models.PositiveSmallIntegerField(default=0)),
                ('proof_source', models.CharField(blank=True, max_length=120)),
                ('partition', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='dashboards.advisorypartition')),
            ],
        ),
        migrations.CreateModel(
            name='AdvisoryRevision',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('updated_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('external_id', models.CharField(max_length=96)),
                ('number', models.PositiveIntegerField()),
                ('published', models.DateTimeField()),
                ('digest', models.CharField(max_length=64)),
                ('parser', models.CharField(default='relay-fixture-v1', max_length=40)),
                ('statement', models.JSONField()),
                ('partition', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='dashboards.advisorypartition')),
                ('previous', models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, to='dashboards.advisoryrevision')),
            ],
        ),
        migrations.CreateModel(
            name='AdvisoryJob',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('updated_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('scopes', models.JSONField()),
                ('processed_at', models.DateTimeField(db_index=True, null=True)),
                ('affected_assets', models.JSONField(default=list)),
                ('revision', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, to='dashboards.advisoryrevision')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='AdvisoryRun',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('updated_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('fence', models.PositiveBigIntegerField()),
                ('scope', models.CharField(max_length=120)),
                ('input_cursor', models.CharField(blank=True, max_length=128)),
                ('next_page', models.PositiveIntegerField(default=1)),
                ('staged', models.JSONField(default=dict)),
                ('state', models.CharField(default='staging', max_length=20)),
                ('reason', models.CharField(blank=True, max_length=64)),
                ('output_cursor', models.CharField(blank=True, max_length=128)),
                ('count', models.PositiveIntegerField(default=0)),
                ('partition', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='dashboards.advisorypartition')),
            ],
        ),
        migrations.AddConstraint(
            model_name='advisorypartition',
            constraint=models.UniqueConstraint(fields=('project', 'source', 'scope'), name='advisory_partition_key'),
        ),
        migrations.AddConstraint(
            model_name='advisorycapability',
            constraint=models.UniqueConstraint(fields=('partition', 'product', 'model', 'branch', 'platform'), name='advisory_capability_key'),
        ),
        migrations.AddConstraint(
            model_name='advisorycapability',
            constraint=models.CheckConstraint(condition=models.Q(('level__lte', 4), models.Q(models.Q(('level', 4), _negated=True), models.Q(('proof_source', ''), _negated=True), _connector='OR')), name='advisory_level_requires_proof'),
        ),
        migrations.AddConstraint(
            model_name='advisoryrevision',
            constraint=models.UniqueConstraint(fields=('partition', 'external_id', 'number'), name='advisory_revision_key'),
        ),
        migrations.AddConstraint(
            model_name='advisoryrun',
            constraint=models.UniqueConstraint(fields=('partition', 'fence'), name='advisory_run_fence'),
        ),
    ]
