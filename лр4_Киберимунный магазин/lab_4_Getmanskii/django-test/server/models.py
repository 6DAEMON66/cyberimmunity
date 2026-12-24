from django.db import models


class Order(models.Model):
    """Заказ. Персональные поля хранятся только в зашифрованном виде."""

    name_enc = models.BinaryField("Зашифрованное имя")
    phone_enc = models.BinaryField("Зашифрованный телефон")
    address_enc = models.BinaryField("Зашифрованный адрес")
    items_enc = models.BinaryField("Зашифрованный список товаров")
    created_at = models.DateTimeField("Дата создания", auto_now_add=True)

    class Meta:
        ordering = ["id"]
        verbose_name = "заказ"
        verbose_name_plural = "заказы"

    def __str__(self):
        return f"Заказ №{self.pk}"
