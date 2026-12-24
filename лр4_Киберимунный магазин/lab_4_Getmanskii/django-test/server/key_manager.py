"""Чтение ключей из переменных среды ОС. Ключи не хранятся в исходном коде."""
import os
from cryptography.fernet import Fernet


def get_required_secret(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"Не задан ключ {name}. Выполните раздел 'Генерация ключей' из HOW_TO_INSTALL.md."
        )
    return value


def get_fernet(name: str) -> Fernet:
    value = get_required_secret(name)
    try:
        return Fernet(value.encode("ascii"))
    except Exception as exc:
        raise RuntimeError(f"Переменная {name} содержит некорректный Fernet-ключ.") from exc


def get_integrity_key() -> bytes:
    return get_required_secret("CI_INTEGRITY_KEY").encode("utf-8")
