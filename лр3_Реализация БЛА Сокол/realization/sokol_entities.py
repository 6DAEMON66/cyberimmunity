import time
import hmac
import hashlib
import ujson as json
import paho.mqtt.client as mqtt

from policies import check_security_policy, ENTITY_INTEGRITY
from sliding_window import SlidingWindowAnalyzer

SECRET_KEY = b'sokol_telemetry_hmac_key_2026'
MONITOR_INBOX = 'sokol/monitor/inbox'


def sign_payload(data_str: str) -> str:
    return hmac.new(SECRET_KEY, data_str.encode('utf-8'), hashlib.sha256).hexdigest()


class BaseEntity:
    """Базовый класс сущности в шине Mosquitto."""

    def __init__(self, name: str, broker_host: str = 'localhost', broker_port: int = 1883):
        self.name = name
        self.integrity = ENTITY_INTEGRITY[name]
        self.broker_host = broker_host
        self.broker_port = broker_port
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"sokol_{name}")
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message

    def _on_connect(self, client, userdata, flags, rc, properties=None):
        if rc == 0:
            client.subscribe(f"sokol/entity/{self.name}")
        else:
            print(f"[{self.name}] Ошибка подключения к Mosquitto: {rc}")

    def _on_message(self, client, userdata, msg):
        try:
            message = json.loads(msg.payload.decode('utf-8'))
            self.handle_message(message)
        except Exception as e:
            print(f"[{self.name}] Ошибка разбора сообщения: {e}")

    def handle_message(self, message: dict):
        pass

    def send(self, destination: str, operation: str, data: dict):
        """Все сообщения отправляются исключительно через Монитор безопасности."""
        envelope = {
            'sender': self.name,
            'destination': destination,
            'operation': operation,
            'data': data,
            'timestamp': time.time(),
        }
        self.client.publish(MONITOR_INBOX, json.dumps(envelope))

    def start(self):
        self.client.connect(self.broker_host, self.broker_port, 60)
        self.client.loop_start()

    def stop(self):
        self.client.loop_stop()
        self.client.disconnect()


class SecurityMonitor(BaseEntity):
    """9. Монитор безопасности (единая точка контроля политик, default deny)."""

    def __init__(self, logger, **kwargs):
        super().__init__('SecurityMonitor', **kwargs)
        self.logger = logger
        self.heartbeats = {name: time.time() for name in ENTITY_INTEGRITY}

    def _on_connect(self, client, userdata, flags, rc, properties=None):
        super()._on_connect(client, userdata, flags, rc, properties)
        if rc == 0:
            client.subscribe(MONITOR_INBOX)

    def handle_message(self, message: dict):
        sender = message.get('sender')
        destination = message.get('destination')
        operation = message.get('operation')

        if sender in self.heartbeats:
            self.heartbeats[sender] = time.time()

        allowed, reason = check_security_policy(sender, destination, operation)
        if allowed:
            self.client.publish(f"sokol/entity/{destination}", json.dumps(message))
        else:
            self.logger.warning(f"[МБ БЛОКИРОВКА] {reason}")
            alert = {
                'sender': 'SecurityMonitor',
                'destination': 'SelfDiagnostics',
                'operation': 'health_metrics',
                'data': {'module': sender, 'code': 'POLICY_VIOLATION', 'detail': reason},
                'timestamp': time.time(),
            }
            self.client.publish("sokol/entity/SelfDiagnostics", json.dumps(alert))


class CommModule(BaseEntity):
    """1. Связь (низкоцелостная)."""

    def __init__(self, **kwargs):
        super().__init__('Comm', **kwargs)

    def receive_external_packet(self, packet: dict):
        self.send('TelemetryFilter', 'raw_telemetry', packet)


class TelemetryFilter(BaseEntity):
    """10. Фильтр телеметрии (повышающая целостность: MAC, anti-replay, скользящее окно)."""

    def __init__(self, **kwargs):
        super().__init__('TelemetryFilter', **kwargs)
        self.last_seq = -1
        self.window_analyzer = SlidingWindowAnalyzer(window_size=15)

    def handle_message(self, message: dict):
        pkt = message['data']
        seq = pkt.get('seq', -1)
        mac = pkt.get('mac', '')
        payload_core = f"{seq}:{pkt.get('lat')}:{pkt.get('lon')}:{pkt.get('vel')}"

        if not hmac.compare_digest(mac, sign_payload(payload_core)):
            self.send('SecurityMonitor', 'bad_packet', {'reason': 'INVALID_MAC'})
            return

        if seq <= self.last_seq:
            self.send('SecurityMonitor', 'bad_packet', {'reason': f'REPLAY_DETECTED seq={seq}'})
            return
        self.last_seq = seq

        is_vel_outlier, vel_msg = self.window_analyzer.check_value('vel', pkt.get('vel', 0.0))
        is_alt_outlier, alt_msg = self.window_analyzer.check_value('alt', pkt.get('alt', 0.0))

        pkt['telem_anomaly'] = is_vel_outlier or is_alt_outlier
        pkt['anomaly_detail'] = vel_msg if is_vel_outlier else (alt_msg if is_alt_outlier else 'OK')
        self.send('PositionVerifier', 'verified_telem', pkt)


class GNSSModule(BaseEntity):
    """4. GNSS (низкоцелостная)."""

    def __init__(self, **kwargs):
        super().__init__('GNSS', **kwargs)

    def publish_fix(self, lat: float, lon: float, eph: float, satellites: int):
        self.send('PositionVerifier', 'gnss_coords', {
            'lat': lat,
            'lon': lon,
            'eph': eph,
            'satellites': satellites,
        })


class INSModule(BaseEntity):
    """5. ИНС (высокоцелостная)."""

    def __init__(self, **kwargs):
        super().__init__('INS', **kwargs)

    def publish_inertial(self, lat: float, lon: float, vel: float, roll: float, pitch: float):
        self.send('PositionVerifier', 'ins_data', {
            'lat': lat,
            'lon': lon,
            'vel': vel,
            'roll': roll,
            'pitch': pitch,
        })


class PositionVerifier(BaseEntity):
    """11. Верификатор позиции (повышающая целостность: кросс-проверка + скользящее окно)."""

    def __init__(self, **kwargs):
        super().__init__('PositionVerifier', **kwargs)
        self.latest_gnss = None
        self.latest_ins = None
        self.latest_telem = None
        self.window_analyzer = SlidingWindowAnalyzer(window_size=15)

    def handle_message(self, message: dict):
        op = message['operation']
        data = message['data']
        if op == 'gnss_coords':
            self.latest_gnss = data
        elif op == 'ins_data':
            self.latest_ins = data
        elif op == 'verified_telem':
            self.latest_telem = data

        if self.latest_gnss and self.latest_ins:
            self._verify_and_forward()

    def _verify_and_forward(self):
        gnss = self.latest_gnss
        ins = self.latest_ins
        telem = self.latest_telem or {}

        eph_outlier, eph_msg = self.window_analyzer.check_value('gnss_eph', gnss['eph'])
        lat_outlier, lat_msg = self.window_analyzer.check_value('gnss_lat', gnss['lat'])

        diff = abs(gnss['lat'] - ins['lat']) + abs(gnss['lon'] - ins['lon'])
        gnss_lost = (gnss['lat'] == 0.0 and gnss['lon'] == 0.0) or gnss['satellites'] < 4

        anomaly_flag = bool(
            gnss_lost or diff > 0.01 or eph_outlier or lat_outlier or telem.get('telem_anomaly', False)
        )

        reason = "OK"
        if gnss_lost:
            reason = (
                f"Потеря/спуфинг GNSS (lat={gnss['lat']}, lon={gnss['lon']}, "
                f"sats={gnss['satellites']}, eph={gnss['eph']:.1f})"
            )
        elif diff > 0.01:
            reason = f"Расхождение GNSS и ИНС превысило порог (diff={diff:.4f})"
        elif eph_outlier or lat_outlier:
            reason = eph_msg if eph_outlier else lat_msg
        elif telem.get('telem_anomaly'):
            reason = telem.get('anomaly_detail', 'Аномалия телеметрии')

        confirmed = {
            'lat': ins['lat'] if anomaly_flag else gnss['lat'],
            'lon': ins['lon'] if anomaly_flag else gnss['lon'],
            'anomaly_flag': anomaly_flag,
            'reason': reason,
            'source': 'INS' if anomaly_flag else 'GNSS+INS',
        }
        self.send('CSU', 'confirmed_position', confirmed)
        self.send('DetectionValidator', 'confirmed_pos', confirmed)
        self.latest_gnss = None


class CameraModule(BaseEntity):
    """8. Камера (низкоцелостная)."""

    def __init__(self, **kwargs):
        super().__init__('Camera', **kwargs)

    def capture_frame(self, frame_id: int, defect_candidate: dict | None = None):
        self.send('DefectDetector', 'road_image', {
            'frame_id': frame_id,
            'candidate': defect_candidate,
        })


class DefectDetector(BaseEntity):
    """7. Модуль детекции дефектов (низкоцелостная)."""

    def __init__(self, **kwargs):
        super().__init__('DefectDetector', **kwargs)

    def handle_message(self, message: dict):
        frame = message['data']
        if frame.get('candidate'):
            self.send('DetectionValidator', 'raw_defect', frame['candidate'])


class DetectionValidator(BaseEntity):
    """12. Валидатор детекции (повышающая целостность)."""

    ALLOWED_TYPES = {'POTHOLE', 'CRACK', 'MARKING_WEAR'}

    def __init__(self, **kwargs):
        super().__init__('DetectionValidator', **kwargs)
        self.current_pos = None
        self.confirm_streak = {}

    def handle_message(self, message: dict):
        if message['operation'] == 'confirmed_pos':
            self.current_pos = message['data']
        elif message['operation'] == 'raw_defect':
            defect = message['data']
            d_type = defect.get('type')
            conf = defect.get('confidence', 0.0)

            if d_type not in self.ALLOWED_TYPES or not (0.75 <= conf <= 1.0):
                self.send('CSU', 'verified_defect', {
                    'valid': False,
                    'reason': f'Невалидный дефект: type={d_type}, conf={conf}',
                })
                return

            self.confirm_streak[d_type] = self.confirm_streak.get(d_type, 0) + 1
            if self.confirm_streak[d_type] >= 2:
                self.send('CSU', 'verified_defect', {
                    'valid': True,
                    'type': d_type,
                    'confidence': conf,
                    'coords': self.current_pos,
                })


class SelfDiagnostics(BaseEntity):
    """6. Система самодиагностики (повышающая целостность)."""

    def __init__(self, **kwargs):
        super().__init__('SelfDiagnostics', **kwargs)
        self.violations = 0

    def handle_message(self, message: dict):
        data = message['data']
        if data.get('code') == 'POLICY_VIOLATION':
            self.violations += 1
            self.send('CSU', 'system_health', {
                'healthy': False,
                'reason': f"Зафиксирована попытка нарушения политики от {data.get('module')}",
            })


class MotionControl(BaseEntity):
    """3. Управление перемещением (высокоцелостная по П2)."""

    def __init__(self, **kwargs):
        super().__init__('MotionControl', **kwargs)
        self.mode = 'MISSION'

    def handle_message(self, message: dict):
        cmd = message['data'].get('command')
        if cmd == 'LAND':
            self.mode = 'EMERGENCY_LANDING'
        self.send('CSU', 'nav_status', {'mode': self.mode, 'status': 'EXECUTED'})


class EventLog(BaseEntity):
    """13. Журнал событий (высокоцелостная, запись только от ЦСУ)."""

    def __init__(self, logger, **kwargs):
        super().__init__('EventLog', **kwargs)
        self.logger = logger

    def handle_message(self, message: dict):
        record = message['data']
        level = record.get('level', 'INFO')
        text = record.get('text', '')
        if level == 'CRITICAL':
            self.logger.critical(f"[ЖУРНАЛ ЦСУ] {text}")
        elif level == 'ERROR':
            self.logger.error(f"[ЖУРНАЛ ЦСУ] {text}")
        elif level == 'WARNING':
            self.logger.warning(f"[ЖУРНАЛ ЦСУ] {text}")
        else:
            self.logger.info(f"[ЖУРНАЛ ЦСУ] {text}")


class CSU(BaseEntity):
    """2. ЦСУ (высокоцелостная, минимальный размер: только решения «продолжать / посадка»)."""

    ZONE_LAT = (47.390, 47.405)
    ZONE_LON = (8.540, 8.550)

    def __init__(self, **kwargs):
        super().__init__('CSU', **kwargs)
        self.landed = False

    def handle_message(self, message: dict):
        op = message['operation']
        data = message['data']

        if op == 'confirmed_position':
            lat, lon = data['lat'], data['lon']
            in_zone = (self.ZONE_LAT[0] <= lat <= self.ZONE_LAT[1]) and (self.ZONE_LON[0] <= lon <= self.ZONE_LON[1])

            if data['anomaly_flag'] or not in_zone:
                if not self.landed:
                    self.landed = True
                    self.send('MotionControl', 'nav_command', {'command': 'LAND', 'lat': lat, 'lon': lon})
                    self.send('EventLog', 'write_log', {
                        'level': 'ERROR',
                        'text': f"АВАРИЙНАЯ ПОСАДКА! Причина: {data['reason']}. Координаты ИНС: ({lat:.6f}, {lon:.6f})",
                    })
            else:
                self.send('MotionControl', 'nav_command', {'command': 'CONTINUE', 'lat': lat, 'lon': lon})
                self.send('EventLog', 'write_log', {
                    'level': 'INFO',
                    'text': f"Полёт в норме ({data['source']}): lat={lat:.6f}, lon={lon:.6f}",
                })

        elif op == 'verified_defect':
            if data.get('valid'):
                self.send('EventLog', 'write_log', {
                    'level': 'INFO',
                    'text': f"Зафиксирован подтверждённый дефект полотна: {data['type']} (conf={data['confidence']})",
                })
            else:
                self.send('EventLog', 'write_log', {
                    'level': 'WARNING',
                    'text': f"Отброшено сообщение детектора: {data.get('reason')}",
                })

        elif op == 'system_health':
            if not data.get('healthy'):
                self.send('EventLog', 'write_log', {
                    'level': 'WARNING',
                    'text': f"Сигнал самодиагностики: {data.get('reason')}",
                })
