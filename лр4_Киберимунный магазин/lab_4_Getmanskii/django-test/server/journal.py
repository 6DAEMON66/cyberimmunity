"""Зашифрованный журнал событий. Данные заказа в журнал не записываются."""
import json
from datetime import datetime, timezone
from pathlib import Path
from django.conf import settings
from .crypto_utils import encrypt_log_text, decrypt_log_text

LOG_DIR = Path(settings.BASE_DIR) / "logs"
LOG_FILE = LOG_DIR / "events.log"


class JournalError(Exception):
    pass


def write_event(event: str, details: dict | None = None) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": str(event),
        "details": details or {},
    }
    serialized = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    encrypted = encrypt_log_text(serialized)
    with LOG_FILE.open("ab") as target:
        target.write(encrypted + b"\n")


def read_events() -> list[dict]:
    if not LOG_FILE.exists():
        return []
    events = []
    try:
        with LOG_FILE.open("rb") as source:
            for line_number, line in enumerate(source, start=1):
                if not line.strip():
                    continue
                plain = decrypt_log_text(line.strip())
                events.append(json.loads(plain))
    except Exception as exc:
        raise JournalError("Не удалось расшифровать журнал: файл повреждён или ключ неверен.") from exc
    return events
