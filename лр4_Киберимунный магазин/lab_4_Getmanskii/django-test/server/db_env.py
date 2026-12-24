"""Шлюз к ORM и SQLite. Вызывать функции этого модуля должен только ЦСУ."""
import json
import sqlite3
from pathlib import Path
from django.conf import settings
from django.db import transaction
from .crypto_utils import encrypt_order_text, decrypt_order_text
from .models import Order


def _items_to_text(items):
    return json.dumps(items, ensure_ascii=False, separators=(",", ":"))


def _order_to_dict(order: Order) -> dict:
    return {
        "id": order.pk,
        "name": decrypt_order_text(order.name_enc),
        "phone": decrypt_order_text(order.phone_enc),
        "address": decrypt_order_text(order.address_enc),
        "items": json.loads(decrypt_order_text(order.items_enc)),
        "created_at": order.created_at.isoformat(),
    }


def snapshot_orders() -> list[dict]:
    """Канонический снимок всех заказов для контроля целостности."""
    return [_order_to_dict(obj) for obj in Order.objects.order_by("id")]


def create_order(data: dict) -> int:
    with transaction.atomic():
        obj = Order.objects.create(
            name_enc=encrypt_order_text(data["name"]),
            phone_enc=encrypt_order_text(data["phone"]),
            address_enc=encrypt_order_text(data["address"]),
            items_enc=encrypt_order_text(_items_to_text(data["items"])),
        )
    return obj.pk


def update_order(order_id: int, data: dict) -> dict:
    with transaction.atomic():
        obj = Order.objects.select_for_update().get(pk=order_id)
        mapping = {
            "name": ("name_enc", encrypt_order_text),
            "phone": ("phone_enc", encrypt_order_text),
            "address": ("address_enc", encrypt_order_text),
            "items": ("items_enc", lambda value: encrypt_order_text(_items_to_text(value))),
        }
        changed_fields = []
        for input_name, (model_field, encoder) in mapping.items():
            if input_name in data:
                setattr(obj, model_field, encoder(data[input_name]))
                changed_fields.append(model_field)
        if changed_fields:
            obj.save(update_fields=changed_fields)
        return _order_to_dict(obj)


def delete_order(order_id: int) -> None:
    with transaction.atomic():
        obj = Order.objects.select_for_update().get(pk=order_id)
        obj.delete()


def create_sqlite_backup(destination: Path) -> Path:
    """Создаёт согласованную копию SQLite через встроенный backup API."""
    source_path = Path(settings.DATABASES["default"]["NAME"])
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    source = sqlite3.connect(str(source_path), timeout=30)
    target = sqlite3.connect(str(destination), timeout=30)
    try:
        source.backup(target)
        target.commit()
    finally:
        target.close()
        source.close()
    return destination
