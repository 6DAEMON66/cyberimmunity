"""Шифрование данных заказа и журнала разными ключами Fernet."""
from .key_manager import get_fernet


def encrypt_order_text(value: str) -> bytes:
    return get_fernet("CI_DATA_KEY").encrypt(value.encode("utf-8"))


def decrypt_order_text(value: bytes) -> str:
    return get_fernet("CI_DATA_KEY").decrypt(bytes(value)).decode("utf-8")


def encrypt_log_text(value: str) -> bytes:
    return get_fernet("CI_LOG_KEY").encrypt(value.encode("utf-8"))


def decrypt_log_text(value: bytes) -> str:
    return get_fernet("CI_LOG_KEY").decrypt(bytes(value)).decode("utf-8")
