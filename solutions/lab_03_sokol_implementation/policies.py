"""Политика потоков данных БЛА «Сокол» по итоговой архитектуре ЛР № 2."""

ENTITY_INTEGRITY = {
    "Comm": "LOW",
    "CSU": "HIGH",
    "MotionControl": "HIGH",
    "GNSS": "LOW",
    "INS": "HIGH",
    "SelfDiagnostics": "UPGRADE",
    "DefectDetector": "LOW",
    "Camera": "LOW",
    "TelemetryFilter": "UPGRADE",
    "PositionVerifier": "UPGRADE",
    "DetectionValidator": "UPGRADE",
    "EventLog": "HIGH",
}

# 12 потоков передачи данных из ЛР № 2 и отдельное правило health_decision.
ALLOWED_FLOWS = {
    ("Comm", "TelemetryFilter", "raw_telemetry"),
    ("TelemetryFilter", "PositionVerifier", "checked_telemetry"),
    ("GNSS", "PositionVerifier", "gnss_position"),
    ("INS", "PositionVerifier", "ins_position"),
    ("PositionVerifier", "CSU", "verified_position"),
    ("PositionVerifier", "DetectionValidator", "verified_position"),
    ("CSU", "MotionControl", "nav_command"),
    ("MotionControl", "CSU", "motion_status"),
    ("Camera", "DefectDetector", "image"),
    ("DefectDetector", "DetectionValidator", "detection_result"),
    ("DetectionValidator", "CSU", "checked_defect_record"),
    ("CSU", "EventLog", "append"),
    ("SelfDiagnostics", "CSU", "health_decision"),
}

HEALTH_STATUS_CODES = frozenset({
    "OK",
    "DEGRADED",
    "POLICY_VIOLATION",
    "FAULT",
})

HEARTBEAT_OPERATION = "heartbeat"


def check_security_policy(sender: str, destination: str, operation: str) -> tuple[bool, str]:
    """Проверить поток по принципу Default Deny."""
    if sender not in ENTITY_INTEGRITY or destination not in ENTITY_INTEGRITY:
        return False, f"Неизвестный участник обмена: {sender} -> {destination}"

    if (
        ENTITY_INTEGRITY[sender] == "LOW"
        and ENTITY_INTEGRITY[destination] == "HIGH"
    ):
        return False, (
            f"Прямой поток низкой целостности запрещён: "
            f"{sender} -> {destination}"
        )

    # Поток № 13: любая сущность может сообщить свой heartbeat.
    if destination == "SelfDiagnostics" and operation == HEARTBEAT_OPERATION:
        return True, "ALLOW: heartbeat"

    if (sender, destination, operation) in ALLOWED_FLOWS:
        return True, "ALLOW"

    return False, (
        f"Default Deny: поток ({sender} -> {destination}, "
        f"operation={operation}) отсутствует в белом списке"
    )
