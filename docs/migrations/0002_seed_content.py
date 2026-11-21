from django.db import migrations


def seed(apps, schema_editor):
    from docs import seed as content
    content.apply(apps.get_model("docs", "DocSection"), apps.get_model("docs", "DocsSettings"))


class Migration(migrations.Migration):
    dependencies = [("docs", "0001_initial")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
