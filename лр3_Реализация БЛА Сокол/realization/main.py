import time
import pandas as pd

from logger_setup import get_sokol_logger
from sokol_entities import (
    SecurityMonitor,
    CommModule,
    TelemetryFilter,
    GNSSModule,
    INSModule,
    PositionVerifier,
    CameraModule,
    DefectDetector,
    DetectionValidator,
    SelfDiagnostics,
    MotionControl,
    EventLog,
    CSU,
    sign_payload,
)


def main():
    logger = get_sokol_logger()
    logger.info("=== Инициализация кибериммунного БЛА «Сокол» (13 сущностей) ===")

    # Создание всех 13 сущностей
    monitor = SecurityMonitor(logger=logger)
    event_log = EventLog(logger=logger)
    csu = CSU()
    motion = MotionControl()
    ins = INSModule()
    gnss = GNSSModule()
    pos_verifier = PositionVerifier()
    telem_filter = TelemetryFilter()
    comm = CommModule()
    camera = CameraModule()
    detector = DefectDetector()
    det_validator = DetectionValidator()
    diagnostics = SelfDiagnostics()

    entities = [
        monitor,
        event_log,
        csu,
        motion,
        ins,
        gnss,
        pos_verifier,
        telem_filter,
        comm,
        camera,
        detector,
        det_validator,
        diagnostics,
    ]

    for entity in entities:
        entity.start()
    time.sleep(1.5)

    # Чтение реальной телеметрии из log.xlsx
    df = pd.read_excel('./log.xlsx')

    # Участок с 65-й по 95-ю строку: переход от нормального полёта к реальной аномалии GNSS (lat=0, lon=0)
    sample_df = df.iloc[65:95]
    last_valid_lat = 47.3977508
    last_valid_lon = 8.5456074

    logger.info("=== ЭТАП 1: Штатный полёт и обработка реального лога (срабатывание скользящего окна) ===")
    for idx, row in sample_df.iterrows():
        lat = float(row['lat'])
        lon = float(row['lon'])
        vel = float(row['vel'])
        alt = float(row['altitude_relative'])
        eph = float(row['eph'])
        sats = int(row['satellites_visible'])

        # ИНС счисляет путь автономно, даже когда спутники пропали
        if lat != 0.0 and lon != 0.0:
            last_valid_lat, last_valid_lon = lat, lon
        else:
            last_valid_lat -= 0.00001  # Имитация счисления пути ИНС

        # 1. Телеметрия через Связь -> Фильтр
        seq = int(idx)
        core = f"{seq}:{last_valid_lat}:{last_valid_lon}:{vel}"
        comm.receive_external_packet({
            'seq': seq,
            'lat': last_valid_lat,
            'lon': last_valid_lon,
            'vel': vel,
            'alt': alt,
            'mac': sign_payload(core),
        })

        # 2. Данные датчиков навигации -> Верификатор позиции
        ins.publish_inertial(last_valid_lat, last_valid_lon, vel, float(row['roll']), float(row['pitch']))
        gnss.publish_fix(lat, lon, eph, sats)

        # 3. Работа полезной нагрузки (камера -> детектор -> валидатор) на первых кадрах
        if idx in (66, 67):
            camera.capture_frame(idx, {'type': 'POTHOLE', 'confidence': 0.92})

        time.sleep(0.15)
        if csu.landed:
            break

    time.sleep(1.0)
    logger.info("=== ЭТАП 2: Проверка негативных сценариев (блокировка Монитором безопасности) ===")

    # Негативный сценарий 1: GNSS пытается напрямую управлять движением (Н -> В)
    gnss.send('MotionControl', 'nav_command', {'command': 'FLY_OUT_OF_ZONE'})
    time.sleep(0.3)

    # Негативный сценарий 2: скомпрометированный Модуль детекции пытается писать напрямую в Журнал (Н -> В)
    detector.send('EventLog', 'write_log', {'level': 'INFO', 'text': 'FAKE_CLEAN_ROAD'})
    time.sleep(0.3)

    # Негативный сценарий 3: Связь пытается обойти Фильтр и отправить команду в ЦСУ (Н -> В)
    comm.send('CSU', 'confirmed_position', {'lat': 0.0, 'lon': 0.0, 'anomaly_flag': False})
    time.sleep(1.0)

    logger.info("=== Остановка всех модулей БЛА «Сокол» ===")
    for entity in entities:
        entity.stop()


if __name__ == '__main__':
    main()
