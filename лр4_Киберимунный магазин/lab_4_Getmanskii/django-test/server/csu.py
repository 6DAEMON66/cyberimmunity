"""ЦСУ — единственная точка, через которую прикладные модули работают с БД и журналом."""
from . import db_env, integrity, journal, backup


class ChecksumMismatch(Exception):
    pass


class OrderNotFound(Exception):
    pass


def _snapshot_checked():
    try:
        rows = db_env.snapshot_orders()
        digest = integrity.verify_baseline(rows)
        return rows, digest
    except integrity.IntegrityNotInitialized:
        raise
    except integrity.IntegrityViolation:
        raise
    except Exception as exc:
        raise integrity.IntegrityViolation(
            "Не удалось безопасно прочитать данные заказа. Операция остановлена."
        ) from exc


def initialize_integrity(force: bool = False) -> str:
    rows = db_env.snapshot_orders()
    return integrity.initialize(rows, force=force)


def write_event(event: str, details: dict | None = None) -> None:
    journal.write_event(event, details)


def create_order(data: dict, source: str = "customer") -> dict:
    # Перед изменением проверяем, что исходная БД не была подменена.
    _snapshot_checked()
    order_id = db_env.create_order(data)
    updated_rows = db_env.snapshot_orders()
    integrity.write_baseline(updated_rows)
    journal.write_event("ORDER_CREATED", {"order_id": order_id, "source": source})
    return {"id": order_id, "message": "Заказ сохранён."}


def get_orders_checksum() -> str:
    _, digest = _snapshot_checked()
    return digest


def get_orders_for_checksum(client_checksum: str) -> tuple[list[dict], str]:
    rows, digest = _snapshot_checked()
    if not client_checksum or client_checksum != digest:
        journal.write_event("CHECKSUM_REQUEST_MISMATCH", {})
        raise ChecksumMismatch("Переданная чексумма устарела или не совпадает. Запросите её заново.")
    return rows, digest


def update_order(order_id: int, data: dict) -> dict:
    _snapshot_checked()
    try:
        updated = db_env.update_order(order_id, data)
    except db_env.Order.DoesNotExist as exc:
        raise OrderNotFound(f"Заказ №{order_id} не найден.") from exc
    integrity.write_baseline(db_env.snapshot_orders())
    journal.write_event("ORDER_UPDATED", {"order_id": order_id, "changed_fields": sorted(data.keys())})
    return updated


def delete_order(order_id: int) -> None:
    _snapshot_checked()
    try:
        db_env.delete_order(order_id)
    except db_env.Order.DoesNotExist as exc:
        raise OrderNotFound(f"Заказ №{order_id} не найден.") from exc
    integrity.write_baseline(db_env.snapshot_orders())
    journal.write_event("ORDER_DELETED", {"order_id": order_id})


def get_journal() -> list[dict]:
    # Событие фиксируется до чтения, поэтому запрос администратора тоже отражается в журнале.
    journal.write_event("JOURNAL_READ", {})
    return journal.read_events()


def create_backup() -> dict:
    _snapshot_checked()
    result = backup.create_backup()
    journal.write_event("DATABASE_BACKUP_CREATED", result)
    return result
