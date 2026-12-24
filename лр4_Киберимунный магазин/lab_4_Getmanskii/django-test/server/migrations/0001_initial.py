# Generated for the lab's Order model.
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = []
    operations = [
        migrations.CreateModel(
            name="Order",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name_enc", models.BinaryField(verbose_name="Зашифрованное имя")),
                ("phone_enc", models.BinaryField(verbose_name="Зашифрованный телефон")),
                ("address_enc", models.BinaryField(verbose_name="Зашифрованный адрес")),
                ("items_enc", models.BinaryField(verbose_name="Зашифрованный список товаров")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="Дата создания")),
            ],
            options={
                "verbose_name": "заказ",
                "verbose_name_plural": "заказы",
                "ordering": ["id"],
            },
        ),
    ]
