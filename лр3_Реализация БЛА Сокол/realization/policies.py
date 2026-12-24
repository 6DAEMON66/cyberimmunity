# Уровни целостности 13 сущностей (из ЛР №2)
ENTITY_INTEGRITY = {
    'Comm': 'LOW',                 # 1. Связь
    'CSU': 'HIGH',                 # 2. ЦСУ
    'MotionControl': 'HIGH',       # 3. Управление перемещением
    'GNSS': 'LOW',                 # 4. GNSS
    'INS': 'HIGH',                 # 5. ИНС
    'SelfDiagnostics': 'UPGRADE',  # 6. Система самодиагностики
    'DefectDetector': 'LOW',       # 7. Модуль детекции дефектов
    'Camera': 'LOW',               # 8. Камера
    'SecurityMonitor': 'HIGH',     # 9. Монитор безопасности
    'TelemetryFilter': 'UPGRADE',  # 10. Фильтр телеметрии
    'PositionVerifier': 'UPGRADE', # 11. Верификатор позиции
    'DetectionValidator': 'UPGRADE',# 12. Валидатор детекции
    'EventLog': 'HIGH',            # 13. Журнал событий
}

# Белый список 14 разрешённых потоков (default deny)
ALLOWED_FLOWS = {
    ('Comm', 'TelemetryFilter', 'raw_telemetry'),             # Поток 1
    ('TelemetryFilter', 'PositionVerifier', 'verified_telem'),# Поток 2
    ('GNSS', 'PositionVerifier', 'gnss_coords'),              # Поток 3
    ('INS', 'PositionVerifier', 'ins_data'),                  # Поток 4
    ('PositionVerifier', 'CSU', 'confirmed_position'),        # Поток 5
    ('PositionVerifier', 'DetectionValidator', 'confirmed_pos'),# Поток 6
    ('CSU', 'MotionControl', 'nav_command'),                  # Поток 7
    ('MotionControl', 'CSU', 'nav_status'),                   # Поток 8
    ('Camera', 'DefectDetector', 'road_image'),               # Поток 9
    ('DefectDetector', 'DetectionValidator', 'raw_defect'),   # Поток 10
    ('DetectionValidator', 'CSU', 'verified_defect'),         # Поток 11
    ('CSU', 'EventLog', 'write_log'),                         # Поток 12
    ('SecurityMonitor', 'SelfDiagnostics', 'health_metrics'), # Поток 13
    ('SelfDiagnostics', 'CSU', 'system_health'),              # Поток 14
}


def check_security_policy(sender: str, destination: str, operation: str) -> tuple[bool, str]:
    if sender not in ENTITY_INTEGRITY or destination not in ENTITY_INTEGRITY:
        return False, f"Неизвестный участник обмена: {sender} -> {destination}"

    # Запрет прямого потока Н -> В
    if ENTITY_INTEGRITY[sender] == 'LOW' and ENTITY_INTEGRITY[destination] == 'HIGH':
        return False, f"Нарушение правила целостности: прямой поток LOW ({sender}) -> HIGH ({destination}) запрещён"

    if (sender, destination, operation) in ALLOWED_FLOWS:
        return True, "ALLOW"

    return False, f"Default Deny: поток ({sender} -> {destination}, op={operation}) отсутствует в белом списке"
