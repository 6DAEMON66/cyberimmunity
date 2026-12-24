"""Запуск учебной модели кибериммунного БЛА «Сокол»."""

import time

import pandas as pd

from logger_setup import get_sokol_logger
from sokol_entities import (
    CSU,
    CameraModule,
    CommModule,
    DefectDetector,
    DetectionValidator,
    EventLog,
    GNSSModule,
    INSModule,
    MotionControl,
    PositionVerifier,
    SelfDiagnostics,
    TelemetryFilter,
    sign_payload,
)


SIMULATION_INTERVAL_SECONDS = 0.15
TELEMETRY_START_ROW = 65
TELEMETRY_END_ROW = 95


def _row_value(row, column: str, default: float = 0.0) -> float:
    value = row.get(column, default)
    if pd.isna(value):
        return float(default)
    return float(value)


def _make_telemetry_packet(
    seq: int,
    lat: float,
    lon: float,
    vel: float,
    alt: float,
    eph: float,
    satellites: int,
    roll: float,
    pitch: float,
) -> dict:
    packet = {
        "seq": int(seq),
        "lat": float(lat),
        "lon": float(lon),
        "vel": float(vel),
        "alt": float(alt),
        "eph": float(eph),
        "satellites": int(satellites),
        "roll": float(roll),
        "pitch": float(pitch),
    }
    packet["mac"] = sign_payload(packet)
    return packet


def _create_entities(logger):
    """Создать ровно 12 сущностей из архитектуры ЛР № 2."""
    return {
        "comm": CommModule(logger=logger),
        "csu": CSU(logger=logger),
        "motion": MotionControl(logger=logger),
        "gnss": GNSSModule(logger=logger),
        "ins": INSModule(logger=logger),
        "diagnostics": SelfDiagnostics(logger=logger),
        "detector": DefectDetector(logger=logger),
        "camera": CameraModule(logger=logger),
        "telemetry_filter": TelemetryFilter(logger=logger),
        "position_verifier": PositionVerifier(logger=logger),
        "detection_validator": DetectionValidator(logger=logger),
        "event_log": EventLog(logger=logger),
    }


def _send_navigation_cycle(
    entities,
    seq: int,
    gnss_lat: float,
    gnss_lon: float,
    ins_lat: float,
    ins_lon: float,
    vel: float,
    alt: float,
    eph: float,
    satellites: int,
    roll: float,
    pitch: float,
):
    packet = _make_telemetry_packet(
        seq, ins_lat, ins_lon, vel, alt, eph, satellites, roll, pitch
    )
    entities["comm"].receive_external_packet(packet)
    entities["ins"].publish_inertial(
        seq, ins_lat, ins_lon, vel, roll, pitch
    )
    entities["gnss"].publish_fix(
        seq, gnss_lat, gnss_lon, eph, satellites
    )
    return packet


def main():
    logger = get_sokol_logger()
    entities = _create_entities(logger)
    started_entities = []

    try:
        logger.info("=== Запуск БЛА «Сокол»: 12 сущностей ===")

        # Самодиагностика запускается первой, чтобы принимать heartbeat.
        ordered_entities = [
            entities["diagnostics"],
            entities["event_log"],
            entities["csu"],
            entities["motion"],
            entities["ins"],
            entities["gnss"],
            entities["position_verifier"],
            entities["telemetry_filter"],
            entities["comm"],
            entities["camera"],
            entities["detector"],
            entities["detection_validator"],
        ]

        for entity in ordered_entities:
            entity.start()
            started_entities.append(entity)

        # Дать MQTT-клиентам подключиться и накопить первые heartbeat.
        time.sleep(4.5)

        logger.info("=== ЭТАП 1: штатная обработка телеметрии ===")
        df = pd.read_excel("./log.xlsx")
        sample_df = df.iloc[TELEMETRY_START_ROW:TELEMETRY_END_ROW]
        if sample_df.empty:
            raise RuntimeError("В log.xlsx отсутствует выбранный участок телеметрии")

        last_valid_lat = 47.3977508
        last_valid_lon = 8.5456074
        last_packet = None
        last_seq = int(sample_df.index[0]) - 1

        for idx, row in sample_df.iterrows():
            seq = int(idx)
            gnss_lat = _row_value(row, "lat")
            gnss_lon = _row_value(row, "lon")
            vel = _row_value(row, "vel")
            alt = _row_value(row, "altitude_relative")
            eph = _row_value(row, "eph", 99.0)
            satellites = int(_row_value(row, "satellites_visible"))
            roll = _row_value(row, "roll")
            pitch = _row_value(row, "pitch")

            # Упрощённая модель ИНС продолжает счисление пути при потере GNSS.
            if gnss_lat != 0.0 and gnss_lon != 0.0:
                last_valid_lat = gnss_lat
                last_valid_lon = gnss_lon
            else:
                last_valid_lat -= 0.00001

            last_packet = _send_navigation_cycle(
                entities,
                seq,
                gnss_lat,
                gnss_lon,
                last_valid_lat,
                last_valid_lon,
                vel,
                alt,
                eph,
                satellites,
                roll,
                pitch,
            )
            last_seq = seq

            # Два кадра нужны для демонстрации проверки повторяемости детекции.
            if seq in (66, 67):
                entities["camera"].capture_frame(
                    seq,
                    {
                        "type": "POTHOLE",
                        "confidence": 0.92,
                        "image_coordinates": {
                            "x": 410 + (seq - 66) * 4,
                            "y": 285 + (seq - 66) * 3,
                        },
                    },
                )

            time.sleep(SIMULATION_INTERVAL_SECONDS)
            if entities["csu"].landed:
                logger.warning("[ЦСУ] штатный цикл прекращён: начата безопасная посадка")
                break

        time.sleep(1.0)

        logger.info("=== ЭТАП 2: НС-1 — подмена GNSS ===")
        attack_seq = last_seq + 1
        _send_navigation_cycle(
            entities,
            attack_seq,
            last_valid_lat + 0.02,
            last_valid_lon + 0.02,
            last_valid_lat,
            last_valid_lon,
            1.2,
            10.0,
            0.8,
            10,
            0.0,
            0.0,
        )
        # Попытка обойти верификатор и обратиться к управлению напрямую.
        entities["gnss"].send(
            "MotionControl",
            "nav_command",
            {
                "command": "continue",
                "lat": last_valid_lat + 0.02,
                "lon": last_valid_lon + 0.02,
            },
        )
        time.sleep(1.0)

        logger.info("=== ЭТАП 3: НС-2 — компрометация модуля детекции ===")
        entities["detector"].send(
            "EventLog",
            "append",
            {
                "level": "INFO",
                "text": "Поддельная запись от модуля детекции",
            },
        )
        entities["detector"].send(
            "CSU",
            "checked_defect_record",
            {"valid": True, "type": "FAKE_CLEAN_ROAD"},
        )
        # Разрешённый путь к валидатору используется для передачи поддельного результата.
        entities["detector"].send(
            "DetectionValidator",
            "detection_result",
            {
                "frame_id": 9999,
                "seq": attack_seq,
                "type": "FAKE_CLEAN_ROAD",
                "confidence": 0.99,
                "image_coordinates": {"x": 500, "y": 300},
            },
        )
        time.sleep(1.0)

        logger.info("=== ЭТАП 4: НС-3 — обход фильтра и повтор телеметрии ===")
        entities["comm"].send(
            "CSU",
            "verified_position",
            {
                "lat": 0.0,
                "lon": 0.0,
                "anomaly_flag": False,
            },
        )
        # Повтор ранее принятого пакета должен быть отклонён по номеру seq.
        if last_packet is not None:
            entities["comm"].receive_external_packet(last_packet)
        time.sleep(2.0)

        logger.info("=== Демонстрация завершена ===")

    except KeyboardInterrupt:
        logger.warning("Получен Ctrl+C: остановка БЛА")
    except Exception:
        logger.exception("Ошибка выполнения лабораторной модели")
        raise
    finally:
        logger.info("=== Остановка сущностей БЛА «Сокол» ===")

        # Сначала останавливаем самодиагностику: отключение остальных
        # клиентов является штатным завершением, а не отказом подсистем.
        diagnostics = entities.get("diagnostics")
        if diagnostics in started_entities:
            diagnostics.stop()
            started_entities.remove(diagnostics)

        for entity in reversed(started_entities):
            entity.stop()


if __name__ == "__main__":
    main()
