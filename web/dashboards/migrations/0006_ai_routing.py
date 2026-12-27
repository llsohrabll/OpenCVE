from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("dashboards", "0005_ai_manager")]
    operations = [
        migrations.AddField(
            model_name="aiendpoint",
            name="response_model",
            field=models.CharField(max_length=150, blank=True, default=""),
        ),
        migrations.AddField(
            model_name="aiendpoint",
            name="reasoning_effort",
            field=models.CharField(
                max_length=6, blank=True, default="",
                choices=[("", "Provider default"), ("none", "None"), ("low", "Low"),
                         ("medium", "Medium"), ("high", "High")],
            ),
        ),
    ]
