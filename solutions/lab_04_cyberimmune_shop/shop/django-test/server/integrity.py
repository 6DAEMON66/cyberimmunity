"""Контроль целостности снимка заказов: SHA-256 + HMAC с отдельным ключом."""
import hashlib
import hmac
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from django.conf import settings
from .key_manager import get_integrity_key

STATE_DIR = Path(settings.BASE_DIR) / "secure_state"
STATE_FILE = STATE_DIR / "orders_integrity.json"


class IntegrityViolation(Exception):
    pass


class IntegrityNotInitialized(Exception):
    pass


def canonical_bytes(rows: list[dict]) -> bytes:
    text = json.dumps(rows, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return text.encode("utf-8")


def checksum(rows: list[dict]) -> str:
    return hashlib.sha256(canonical_bytes(rows)).hexdigest()


def _hmac_key() -> bytes:
    return get_integrity_key()


def _signature(digest: str) -> str:
    return hmac.new(_hmac_key(), digest.encode("ascii"), hashlib.sha256).hexdigest()


def write_baseline(rows: list[dict]) -> str:
    digest = checksum(rows)
    record = {
        "sha256": digest,
        "hmac": _signature(digest),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=STATE_DIR, delete=False, suffix=".tmp"
        ) as temp:
            json.dump(record, temp, ensure_ascii=False, indent=2)
            temp_name = temp.name
        os.replace(temp_name, STATE_FILE)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)
    return digest


def verify_baseline(rows: list[dict]) -> str:
    if not STATE_FILE.exists():
        raise IntegrityNotInitialized(
            "Эталон целостности ещё не создан. Выполните: python manage.py init_integrity"
        )
    try:
        with STATE_FILE.open("r", encoding="utf-8") as source:
            stored = json.load(source)
        stored_digest = stored["sha256"]
        stored_hmac = stored["hmac"]
    except Exception as exc:
        raise IntegrityViolation("Файл эталона целостности повреждён или имеет неверный формат.") from exc

    actual_digest = checksum(rows)
    actual_hmac = _signature(actual_digest)
    if not hmac.compare_digest(str(stored_digest), actual_digest):
        raise IntegrityViolation("Чексумма заказов не совпадает с эталоном. Выдача данных заблокирована.")
    if not hmac.compare_digest(str(stored_hmac), actual_hmac):
        raise IntegrityViolation("HMAC эталона не совпадает. Выдача данных заблокирована.")
    return actual_digest


def initialize(rows: list[dict], force: bool = False) -> str:
    if STATE_FILE.exists() and not force:
        return verify_baseline(rows)
    return write_baseline(rows)
