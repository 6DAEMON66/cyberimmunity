"""Модуль формирования ответов для административного клиента. К БД не обращается."""


def checksum_response(value: str) -> dict:
    return {"checksum": value}


def orders_response(orders: list[dict], value: str) -> dict:
    return {"orders": orders, "checksum": value}


def journal_response(events: list[dict]) -> dict:
    return {"events": events, "count": len(events)}
