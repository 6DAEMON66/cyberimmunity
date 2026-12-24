"""Сервис резервного копирования. Вызывается ЦСУ, напрямую из View не вызывается."""
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from django.conf import settings
from . import db_env


def create_backup() -> dict:
    backup_dir = Path(settings.BASE_DIR) / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    backup_path = backup_dir / f"orders_{timestamp}.sqlite3"
    db_env.create_sqlite_backup(backup_path)
    digest = hashlib.sha256(backup_path.read_bytes()).hexdigest()
    checksum_path = backup_path.with_suffix(backup_path.suffix + ".sha256")
    checksum_path.write_text(f"{digest}  {backup_path.name}\n", encoding="utf-8")
    return {"file": backup_path.name, "sha256": digest}
