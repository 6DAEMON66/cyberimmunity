"""Программные сущности БЛА «Сокол» и их MQTT-взаимодействие."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import threading
import time
from collections import defaultdict
from typing import Any

import paho.mqtt.client as mqtt

from policies import ENTITY_INTEGRITY, HEALTH_STATUS_CODES, check_security_policy
from sliding_window import SlidingWindowAnalyzer


# Демонстрационный ключ. Для реальной системы нужен защищённый ключевой контур.
SECRET_KEY = b"sokol_telemetry_hmac_key_2026"
SIGNED_TELEMETRY_FIELDS = (
    "seq", "lat", "lon", "vel", "alt", "eph",
    "satellites", "roll", "pitch",
)
HEALTH_INTERVAL_SECONDS = 1.0
MAINTENANCE_INTERVAL_SECONDS = 0.5


def sign_payload(payload: dict[str, Any]) -> str:
    """Создать HMAC-SHA256 для всех значимых полей телеметрического пакета."""
    signed_part = {field: payload.get(field) for field in SIGNED_TELEMETRY_FIELDS}
    canonical = json.dumps(
        signed_part,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(
        SECRET_KEY, canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()


class BaseEntity:
    """Базовая MQTT-сущность с локальной проверкой политики Default Deny."""

    def __init__(
        self,
        name: str,
        broker_host: str = "localhost",
        broker_port: int = 1883,
        logger: logging.Logger | None = None,
    ):
        if name not in ENTITY_INTEGRITY:
            raise ValueError(f"Неизвестная сущность: {name}")

        self.name = name
        self.integrity = ENTITY_INTEGRITY[name]
        self.broker_host = broker_host
        self.broker_port = broker_port
        self.logger = logger or logging.getLogger("SokolJournal")

        self.client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"sokol_{name}",
        )
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.client.on_message = self._on_message

        self._connected = threading.Event()
        self._stop_event = threading.Event()
        self._heartbeat_thread: threading.Thread | None = None
        self._maintenance_thread: threading.Thread | None = None
        self._status_code = "OK"
        self._status_detail = ""

    @property
    def topic(self) -> str:
        return f"sokol/entity/{self.name}"

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        code = getattr(reason_code, "value", reason_code)
        if code == 0:
            self._connected.set()
            client.subscribe(self.topic)
            self.logger.info("[%s] подключена к Mosquitto", self.name)
        else:
            self.logger.error(
                "[%s] ошибка подключения к Mosquitto: %s",
                self.name,
                reason_code,
            )

    def _on_disconnect(
        self, client, userdata, disconnect_flags, reason_code, properties=None
    ):
        self._connected.clear()
        if not self._stop_event.is_set():
            self.logger.warning(
                "[%s] соединение с Mosquitto прервано: %s",
                self.name,
                reason_code,
            )

    def _on_message(self, client, userdata, msg):
        try:
            message = json.loads(msg.payload.decode("utf-8"))
            if not isinstance(message, dict):
                raise ValueError("Сообщение должно быть JSON-объектом")

            sender = message.get("sender")
            destination = message.get("destination")
            operation = message.get("operation")
            data = message.get("data")

            if destination != self.name:
                self.report_status(
                    "POLICY_VIOLATION",
                    f"Получено сообщение с неверным адресатом: {destination}",
                )
                return

            allowed, reason = check_security_policy(sender, self.name, operation)
            if not allowed:
                self.logger.warning(
                    "[%s] отклонено входящее сообщение: %s",
                    self.name,
                    reason,
                )
                self.report_status("POLICY_VIOLATION", reason)
                return

            if not isinstance(data, dict):
                raise ValueError("Поле data должно быть JSON-объектом")

            self.handle_message(message)
        except Exception:
            self.logger.exception("[%s] ошибка обработки MQTT-сообщения", self.name)
            self.report_status("FAULT", "Ошибка обработки входящего сообщения")

    def handle_message(self, message: dict[str, Any]):
        """Переопределяется конкретной сущностью."""

    def send(
        self,
        destination: str,
        operation: str,
        data: dict[str, Any],
    ) -> bool:
        """Проверить разрешённость потока и отправить сообщение адресату."""
        allowed, reason = check_security_policy(
            self.name, destination, operation
        )
        if not allowed:
            self.logger.warning("[%s] отправка заблокирована: %s", self.name, reason)
            self.report_status("POLICY_VIOLATION", reason)
            return False

        if not self._connected.is_set():
            self.logger.error(
                "[%s] сообщение не отправлено: MQTT-клиент не подключён",
                self.name,
            )
            self.report_status("FAULT", "Нет соединения с MQTT-брокером")
            return False

        envelope = {
            "sender": self.name,
            "destination": destination,
            "operation": operation,
            "data": data,
            "timestamp": time.time(),
        }
        try:
            result = self.client.publish(
                f"sokol/entity/{destination}",
                json.dumps(envelope, ensure_ascii=False, allow_nan=False),
                qos=1,
            )
            if result.rc != mqtt.MQTT_ERR_SUCCESS:
                self.report_status("FAULT", f"Ошибка публикации MQTT: код {result.rc}")
                return False
            return True
        except (TypeError, ValueError):
            self.logger.exception("[%s] не удалось сериализовать сообщение", self.name)
            self.report_status("FAULT", "Ошибка сериализации MQTT-сообщения")
            return False

    def report_status(self, status_code: str, detail: str = ""):
        """Передать самодиагностике код состояния по разрешённому потоку."""
        if status_code not in HEALTH_STATUS_CODES:
            status_code = "FAULT"

        self._status_code = status_code
        self._status_detail = detail

        if self.name != "SelfDiagnostics" and self._connected.is_set():
            self.send(
                "SelfDiagnostics",
                "heartbeat",
                {"status_code": self._status_code, "detail": self._status_detail},
            )

    def _heartbeat_loop(self):
        while not self._stop_event.is_set():
            if self._connected.wait(timeout=0.25):
                self.send(
                    "SelfDiagnostics",
                    "heartbeat",
                    {"status_code": self._status_code, "detail": self._status_detail},
                )
                if self._stop_event.wait(HEALTH_INTERVAL_SECONDS):
                    break

    def maintenance(self):
        """Периодическая проверка; переопределяется при необходимости."""

    def _maintenance_loop(self):
        while not self._stop_event.is_set():
            try:
                self.maintenance()
            except Exception:
                self.logger.exception("[%s] ошибка периодической проверки", self.name)
                self.report_status("FAULT", "Ошибка периодической проверки")
            self._stop_event.wait(MAINTENANCE_INTERVAL_SECONDS)

    def start(self):
        self.client.connect(self.broker_host, self.broker_port, 60)
        self.client.loop_start()

        self._maintenance_thread = threading.Thread(
            target=self._maintenance_loop,
            name=f"{self.name}-maintenance",
            daemon=True,
        )
        self._maintenance_thread.start()

        if self.name != "SelfDiagnostics":
            self._heartbeat_thread = threading.Thread(
                target=self._heartbeat_loop,
                name=f"{self.name}-heartbeat",
                daemon=True,
            )
            self._heartbeat_thread.start()

    def stop(self):
        self._stop_event.set()
        for thread in (self._heartbeat_thread, self._maintenance_thread):
            if thread and thread.is_alive():
                thread.join(timeout=2.0)
        try:
            self.client.loop_stop()
            self.client.disconnect()
        except Exception:
            self.logger.exception("[%s] ошибка при остановке MQTT-клиента", self.name)


class CommModule(BaseEntity):
    """1. Связь — получает внешний пакет телеметрии."""

    def __init__(self, **kwargs):
        super().__init__("Comm", **kwargs)

    def receive_external_packet(self, packet: dict[str, Any]) -> bool:
        return self.send("TelemetryFilter", "raw_telemetry", packet)


class TelemetryFilter(BaseEntity):
    """Фильтр телеметрии — MAC, anti-replay и анализ временных рядов."""

    def __init__(self, **kwargs):
        super().__init__("TelemetryFilter", **kwargs)
        self.last_seq = -1
        self.window_analyzer = SlidingWindowAnalyzer(
            window_size=15,
            min_samples=8,
        )

    def handle_message(self, message: dict[str, Any]):
        packet = dict(message["data"])

        try:
            seq = int(packet["seq"])
            supplied_mac = str(packet["mac"])
            expected_mac = sign_payload(packet)
        except (KeyError, TypeError, ValueError):
            self.report_status("DEGRADED", "Пакет телеметрии имеет неверный формат")
            return

        if not hmac.compare_digest(supplied_mac, expected_mac):
            self.logger.warning("[Фильтр телеметрии] отклонён пакет: неверный MAC")
            self.report_status("DEGRADED", "INVALID_MAC")
            return

        if seq <= self.last_seq:
            self.logger.warning(
                "[Фильтр телеметрии] повторная передача пакета seq=%s",
                seq,
            )
            self.report_status("DEGRADED", f"REPLAY_DETECTED seq={seq}")
            return

        numeric_fields = ("lat", "lon", "vel", "alt", "eph", "roll", "pitch")
        try:
            for field in numeric_fields:
                packet[field] = float(packet[field])
                if not math.isfinite(packet[field]):
                    raise ValueError(f"Поле {field} не является конечным числом")
            packet["satellites"] = int(packet["satellites"])
        except (KeyError, TypeError, ValueError):
            self.report_status("DEGRADED", "В телеметрии обнаружены некорректные поля")
            return

        self.last_seq = seq
        vel_outlier, vel_detail = self.window_analyzer.check_value(
            "vel", packet["vel"]
        )
        alt_outlier, alt_detail = self.window_analyzer.check_value(
            "alt", packet["alt"]
        )

        packet["telem_anomaly"] = vel_outlier or alt_outlier
        packet["anomaly_detail"] = (
            vel_detail if vel_outlier
            else alt_detail if alt_outlier
            else "OK"
        )

        if packet["telem_anomaly"]:
            self.report_status("DEGRADED", packet["anomaly_detail"])

        self.send("PositionVerifier", "checked_telemetry", packet)


class GNSSModule(BaseEntity):
    """4. GNSS — низкоцелостный источник спутниковых координат."""

    def __init__(self, **kwargs):
        super().__init__("GNSS", **kwargs)

    def publish_fix(
        self,
        seq: int,
        lat: float,
        lon: float,
        eph: float,
        satellites: int,
    ) -> bool:
        return self.send(
            "PositionVerifier",
            "gnss_position",
            {
                "seq": seq,
                "lat": lat,
                "lon": lon,
                "eph": eph,
                "satellites": satellites,
            },
        )


class INSModule(BaseEntity):
    """5. ИНС — высокоцелостный источник инерциальных данных."""

    def __init__(self, **kwargs):
        super().__init__("INS", **kwargs)

    def publish_inertial(
        self,
        seq: int,
        lat: float,
        lon: float,
        vel: float,
        roll: float,
        pitch: float,
    ) -> bool:
        return self.send(
            "PositionVerifier",
            "ins_position",
            {
                "seq": seq,
                "lat": lat,
                "lon": lon,
                "vel": vel,
                "roll": roll,
                "pitch": pitch,
            },
        )


class PositionVerifier(BaseEntity):
    """Сопоставляет данные одного цикла GNSS, ИНС и фильтра."""

    REQUIRED_INPUTS = {
        "checked_telemetry",
        "gnss_position",
        "ins_position",
    }

    def __init__(self, **kwargs):
        super().__init__("PositionVerifier", **kwargs)
        self.pending: dict[int, dict[str, Any]] = {}
        self.pending_lock = threading.Lock()
        self.last_valid_position = {"lat": 0.0, "lon": 0.0}
        self.input_timeout_seconds = 2.5

    def handle_message(self, message: dict[str, Any]):
        operation = message["operation"]
        data = message["data"]
        try:
            seq = int(data["seq"])
        except (KeyError, TypeError, ValueError):
            self.report_status("DEGRADED", "Входные данные не содержат номер цикла")
            return

        completed_entry = None
        expired_entries = []
        with self.pending_lock:
            entry = self.pending.setdefault(
                seq,
                {"created_at": time.monotonic()},
            )
            entry[operation] = data

            if self.REQUIRED_INPUTS.issubset(entry):
                completed_entry = self.pending.pop(seq)

            # Ограничиваем число незавершённых циклов.
            for old_seq in list(self.pending):
                if old_seq < seq - 32:
                    expired_entries.append(
                        (old_seq, self.pending.pop(old_seq))
                    )

        if completed_entry is not None:
            self._verify_and_forward(seq, completed_entry)

        for old_seq, old_entry in expired_entries:
            self._fail_incomplete(old_seq, old_entry)

    def _verify_and_forward(self, seq: int, entry: dict[str, Any]):
        gnss = entry["gnss_position"]
        ins = entry["ins_position"]
        telemetry = entry["checked_telemetry"]

        gnss_lost = (
            (gnss["lat"] == 0.0 and gnss["lon"] == 0.0)
            or gnss["satellites"] < 4
        )
        position_diff = (
            abs(gnss["lat"] - ins["lat"])
            + abs(gnss["lon"] - ins["lon"])
        )
        telemetry_diff = (
            abs(telemetry["lat"] - ins["lat"])
            + abs(telemetry["lon"] - ins["lon"])
        )

        anomaly = bool(
            gnss_lost
            or position_diff > 0.01
            or telemetry_diff > 0.01
            or telemetry.get("telem_anomaly", False)
        )

        if gnss_lost:
            reason = "Потеря или недостоверность сигнала GNSS"
        elif position_diff > 0.01:
            reason = f"Расхождение GNSS и ИНС: {position_diff:.6f}"
        elif telemetry_diff > 0.01:
            reason = f"Расхождение телеметрии и ИНС: {telemetry_diff:.6f}"
        elif telemetry.get("telem_anomaly"):
            reason = telemetry.get("anomaly_detail", "Аномалия телеметрии")
        else:
            reason = "OK"

        position = {
            "seq": seq,
            "lat": ins["lat"] if anomaly else gnss["lat"],
            "lon": ins["lon"] if anomaly else gnss["lon"],
            "anomaly_flag": anomaly,
            "reason": reason,
            "source": "INS" if anomaly else "GNSS+INS",
        }

        if not anomaly:
            self.last_valid_position = {
                "lat": position["lat"],
                "lon": position["lon"],
            }

        self._forward_position(position)

    def _fail_incomplete(self, seq: int, entry: dict[str, Any]):
        """Неполный набор входных данных не считается безопасной позицией."""
        ins = entry.get("ins_position")
        fallback = ins or self.last_valid_position
        position = {
            "seq": seq,
            "lat": float(fallback.get("lat", 0.0)),
            "lon": float(fallback.get("lon", 0.0)),
            "anomaly_flag": True,
            "reason": "Не получены все данные одного цикла для проверки позиции",
            "source": "INS" if ins else "LAST_KNOWN",
        }
        self.report_status("DEGRADED", position["reason"])
        self._forward_position(position)

    def _forward_position(self, position: dict[str, Any]):
        self.send("CSU", "verified_position", position)
        self.send("DetectionValidator", "verified_position", position)

    def maintenance(self):
        now = time.monotonic()
        with self.pending_lock:
            expired = [
                seq
                for seq, entry in self.pending.items()
                if now - entry["created_at"] > self.input_timeout_seconds
            ]
            expired_entries = [
                (seq, self.pending.pop(seq))
                for seq in expired
            ]

        for seq, entry in expired_entries:
            self._fail_incomplete(seq, entry)


class CameraModule(BaseEntity):
    """8. Камера — передаёт кадр модулю детекции."""

    def __init__(self, **kwargs):
        super().__init__("Camera", **kwargs)

    def capture_frame(
        self,
        frame_id: int,
        candidate: dict[str, Any] | None = None,
    ) -> bool:
        return self.send(
            "DefectDetector",
            "image",
            {"frame_id": frame_id, "seq": int(frame_id), "candidate": candidate},
        )


class DefectDetector(BaseEntity):
    """7. Модуль детекции — формирует результат по принятому кадру."""

    def __init__(self, **kwargs):
        super().__init__("DefectDetector", **kwargs)

    def handle_message(self, message: dict[str, Any]):
        frame = message["data"]
        candidate = frame.get("candidate")
        if not candidate:
            return

        result = dict(candidate)
        result["frame_id"] = frame.get("frame_id")
        result["seq"] = frame.get("seq", frame.get("frame_id"))
        self.send("DetectionValidator", "detection_result", result)


class DetectionValidator(BaseEntity):
    """12. Проверяет результат детекции и связывает его с позицией того же цикла."""

    ALLOWED_TYPES = {"POTHOLE", "CRACK", "MARKING_WEAR"}
    IMAGE_WIDTH = 1920
    IMAGE_HEIGHT = 1080
    PENDING_TIMEOUT_SECONDS = 3.0

    def __init__(self, **kwargs):
        super().__init__("DetectionValidator", **kwargs)
        self.positions_by_seq: dict[int, dict[str, Any]] = {}
        self.pending_results: dict[int, list[tuple[float, dict[str, Any]]]] = defaultdict(list)
        self.state_lock = threading.Lock()
        self.observed_frames: dict[str, set[int]] = defaultdict(set)
        self.confirmed_types: set[str] = set()

    def _reject(self, reason: str):
        self.send(
            "CSU",
            "checked_defect_record",
            {"valid": False, "reason": reason},
        )

    def handle_message(self, message: dict[str, Any]):
        operation = message["operation"]
        data = message["data"]

        if operation == "verified_position":
            try:
                seq = int(data["seq"])
            except (KeyError, TypeError, ValueError):
                self._reject("Проверенная позиция не содержит номер цикла")
                return

            with self.state_lock:
                self.positions_by_seq[seq] = data
                waiting = self.pending_results.pop(seq, [])
                for old_seq in sorted(self.positions_by_seq)[:-64]:
                    self.positions_by_seq.pop(old_seq, None)

            for _, result in waiting:
                self._validate_result(result, data)
            return

        if operation != "detection_result":
            return

        try:
            seq = int(data.get("seq", data.get("frame_id")))
        except (TypeError, ValueError):
            self._reject("Результат детекции не содержит номер цикла")
            return

        with self.state_lock:
            position = self.positions_by_seq.get(seq)
            if position is None:
                self.pending_results[seq].append((time.monotonic(), dict(data)))
                return

        self._validate_result(data, position)

    def _validate_result(
        self,
        data: dict[str, Any],
        position: dict[str, Any],
    ):
        defect_type = data.get("type")
        confidence = data.get("confidence", 0.0)
        frame_id = data.get("frame_id")
        image_coordinates = data.get("image_coordinates")

        if not isinstance(defect_type, str) or defect_type not in self.ALLOWED_TYPES:
            self._reject(f"Недопустимый тип дефекта: {defect_type}")
            return

        try:
            confidence = float(confidence)
            frame_id = int(frame_id)
            x = float(image_coordinates["x"])
            y = float(image_coordinates["y"])
        except (TypeError, ValueError, KeyError):
            self._reject("Не заполнены confidence, frame_id или координаты кадра")
            return

        if (
            not math.isfinite(confidence)
            or not 0.75 <= confidence <= 1.0
        ):
            self._reject(f"Недопустимая достоверность результата: {confidence}")
            return

        if (
            not math.isfinite(x)
            or not math.isfinite(y)
            or not (0 <= x < self.IMAGE_WIDTH)
            or not (0 <= y < self.IMAGE_HEIGHT)
        ):
            self._reject("Координаты дефекта выходят за границы изображения")
            return

        if position.get("anomaly_flag"):
            self._reject(
                "Позиция цикла недостоверна — дефект нельзя привязать к маршруту"
            )
            return

        if frame_id in self.observed_frames[defect_type]:
            self._reject(f"Повторный результат для кадра {frame_id}")
            return

        self.observed_frames[defect_type].add(frame_id)
        if len(self.observed_frames[defect_type]) < 2:
            return
        if defect_type in self.confirmed_types:
            return

        self.confirmed_types.add(defect_type)
        self.send(
            "CSU",
            "checked_defect_record",
            {
                "valid": True,
                "type": defect_type,
                "confidence": confidence,
                "frame_ids": sorted(self.observed_frames[defect_type]),
                "image_coordinates": {"x": x, "y": y},
                "position": {
                    "lat": position["lat"],
                    "lon": position["lon"],
                },
            },
        )

    def maintenance(self):
        now = time.monotonic()
        expired = []
        with self.state_lock:
            for seq, results in list(self.pending_results.items()):
                kept = []
                for created_at, result in results:
                    if now - created_at > self.PENDING_TIMEOUT_SECONDS:
                        expired.append(seq)
                    else:
                        kept.append((created_at, result))
                if kept:
                    self.pending_results[seq] = kept
                else:
                    self.pending_results.pop(seq, None)

            for old_seq in sorted(self.pending_results)[:-64]:
                self.pending_results.pop(old_seq, None)

        for seq in expired:
            self._reject(
                f"Для результата детекции цикла {seq} не получена проверенная позиция"
            )


class SelfDiagnostics(BaseEntity):
    """Следит за heartbeat сущностей и передаёт решение ЦСУ."""

    MONITORED_ENTITIES = tuple(
        name for name in ENTITY_INTEGRITY if name != "SelfDiagnostics"
    )

    def __init__(
        self,
        heartbeat_timeout: float = 3.5,
        startup_grace: float = 4.0,
        **kwargs,
    ):
        super().__init__("SelfDiagnostics", **kwargs)
        self.heartbeat_timeout = heartbeat_timeout
        self.startup_grace = startup_grace
        self.started_at = time.monotonic()
        self.last_seen: dict[str, float] = {}
        self.status_by_entity: dict[str, str] = {}
        self.detail_by_entity: dict[str, str] = {}
        self.last_decision: tuple[Any, ...] | None = None

    def handle_message(self, message: dict[str, Any]):
        if message["operation"] != "heartbeat":
            return

        sender = message["sender"]
        data = message["data"]
        if sender not in self.MONITORED_ENTITIES:
            return

        status = data.get("status_code", "FAULT")
        if status not in HEALTH_STATUS_CODES:
            status = "FAULT"

        self.last_seen[sender] = time.monotonic()
        self.status_by_entity[sender] = status
        self.detail_by_entity[sender] = str(data.get("detail", ""))

    def maintenance(self):
        now = time.monotonic()
        if now - self.started_at < self.startup_grace:
            return

        issues = []
        for entity in self.MONITORED_ENTITIES:
            last_seen = self.last_seen.get(entity)
            if last_seen is None or now - last_seen > self.heartbeat_timeout:
                issues.append(f"{entity}: heartbeat отсутствует или устарел")
                continue

            status = self.status_by_entity.get(entity, "FAULT")
            if status != "OK":
                detail = self.detail_by_entity.get(entity, "")
                suffix = f" ({detail})" if detail else ""
                issues.append(f"{entity}: {status}{suffix}")

        healthy = not issues
        fingerprint = (healthy, tuple(sorted(issues)))
        if fingerprint == self.last_decision:
            return

        reason = (
            "Все контролируемые сущности отвечают штатно"
            if healthy else "; ".join(issues)
        )
        sent = self.send(
            "CSU",
            "health_decision",
            {
                "healthy": healthy,
                "status_code": "OK" if healthy else "DEGRADED",
                "reason": reason,
                "affected_entities": [
                    item.split(":", 1)[0] for item in issues
                ],
            },
        )
        if sent:
            self.last_decision = fingerprint


class MotionControl(BaseEntity):
    """3. Рассчитывает параметры движения и выполняет команду ЦСУ."""

    def __init__(
        self,
        mission_target: tuple[float, float] = (47.398, 8.546),
        **kwargs,
    ):
        super().__init__("MotionControl", **kwargs)
        self.mode = "MISSION"
        self.mission_target = mission_target

    @staticmethod
    def _route_parameters(
        lat: float,
        lon: float,
        target_lat: float,
        target_lon: float,
    ) -> tuple[float, float]:
        earth_radius = 6_371_000.0
        lat1 = math.radians(lat)
        lat2 = math.radians(target_lat)
        delta_lat = math.radians(target_lat - lat)
        delta_lon = math.radians(target_lon - lon)

        a = (
            math.sin(delta_lat / 2) ** 2
            + math.cos(lat1) * math.cos(lat2)
            * math.sin(delta_lon / 2) ** 2
        )
        a = min(1.0, max(0.0, a))
        distance = 2 * earth_radius * math.atan2(
            math.sqrt(a),
            math.sqrt(max(0.0, 1.0 - a)),
        )
        y = math.sin(delta_lon) * math.cos(lat2)
        x = (
            math.cos(lat1) * math.sin(lat2)
            - math.sin(lat1) * math.cos(lat2) * math.cos(delta_lon)
        )
        azimuth = (math.degrees(math.atan2(y, x)) + 360.0) % 360.0
        return azimuth, distance

    def handle_message(self, message: dict[str, Any]):
        if message["operation"] != "nav_command":
            return

        data = message["data"]
        command = str(data.get("command", "")).lower()
        lat = float(data.get("lat", 0.0))
        lon = float(data.get("lon", 0.0))

        if command == "land":
            self.mode = "EMERGENCY_LANDING"
        elif command == "continue":
            self.mode = "MISSION"
        else:
            self.report_status("DEGRADED", f"Неизвестная команда движения: {command}")
            return

        azimuth, distance = self._route_parameters(
            lat, lon, self.mission_target[0], self.mission_target[1]
        )
        self.send(
            "CSU",
            "motion_status",
            {
                "azimuth": round(azimuth, 2),
                "distance": round(distance, 2),
                "target_reached": distance <= 5.0,
                "mode": self.mode,
            },
        )


class EventLog(BaseEntity):
    """Журнал событий — принимает записи только от ЦСУ."""

    def __init__(self, **kwargs):
        super().__init__("EventLog", **kwargs)

    def handle_message(self, message: dict[str, Any]):
        event = message["data"]
        level = str(event.get("level", "INFO")).upper()
        text = str(event.get("text", ""))

        log_method = {
            "DEBUG": self.logger.debug,
            "INFO": self.logger.info,
            "WARNING": self.logger.warning,
            "ERROR": self.logger.error,
            "CRITICAL": self.logger.critical,
        }.get(level, self.logger.info)
        log_method("[ЖУРНАЛ ЦСУ] %s", text)


class CSU(BaseEntity):
    """Принимает проверенные данные и выбирает: продолжать полёт или садиться."""

    ZONE_LAT = (47.390, 47.405)
    ZONE_LON = (8.540, 8.550)

    def __init__(self, **kwargs):
        super().__init__("CSU", **kwargs)
        self.landed = False
        self.last_motion_status: dict[str, Any] | None = None

    def _append_event(self, level: str, text: str):
        self.send("EventLog", "append", {"level": level, "text": text})

    def _start_landing(
        self,
        reason: str,
        lat: float | None = None,
        lon: float | None = None,
    ):
        position = {"lat": float(lat or 0.0), "lon": float(lon or 0.0)}

        # Команду посадки отправляем только один раз. Дополнительные
        # аномалии после её начала всё равно фиксируем в журнале ЦСУ.
        if self.landed:
            self._append_event(
                "WARNING",
                (
                    f"Дополнительная аномалия после начала посадки: {reason}. "
                    f"Позиция: ({position['lat']:.6f}, {position['lon']:.6f})"
                ),
            )
            return

        self.landed = True
        self.send(
            "MotionControl",
            "nav_command",
            {"command": "land", **position},
        )
        self._append_event(
            "ERROR",
            (
                f"Аварийная посадка. Причина: {reason}. "
                f"Позиция: ({position['lat']:.6f}, {position['lon']:.6f})"
            ),
        )

    def _handle_position(self, data: dict[str, Any]):
        lat = float(data["lat"])
        lon = float(data["lon"])
        in_zone = (
            self.ZONE_LAT[0] <= lat <= self.ZONE_LAT[1]
            and self.ZONE_LON[0] <= lon <= self.ZONE_LON[1]
        )

        if data.get("anomaly_flag") or not in_zone:
            self._start_landing(
                data.get("reason", "Позиция вне разрешённой зоны"),
                lat,
                lon,
            )
            return

        if self.landed:
            return

        self.send(
            "MotionControl",
            "nav_command",
            {"command": "continue", "lat": lat, "lon": lon},
        )
        self._append_event(
            "INFO",
            (
                f"Позиция проверена ({data.get('source', 'GNSS+INS')}): "
                f"lat={lat:.6f}, lon={lon:.6f}"
            ),
        )

    def handle_message(self, message: dict[str, Any]):
        operation = message["operation"]
        data = message["data"]

        if operation == "verified_position":
            self._handle_position(data)

        elif operation == "checked_defect_record":
            if data.get("valid"):
                position = data.get("position", {})
                self._append_event(
                    "INFO",
                    (
                        f"Подтверждён дефект: {data.get('type')}, "
                        f"confidence={data.get('confidence')}, "
                        f"координаты=({position.get('lat')}, {position.get('lon')})"
                    ),
                )
            else:
                self._append_event(
                    "WARNING",
                    f"Результат детекции отклонён: {data.get('reason')}",
                )

        elif operation == "health_decision":
            if not data.get("healthy", False):
                self._start_landing(
                    f"Самодиагностика: {data.get('reason', 'обнаружен отказ')}"
                )
            else:
                self.logger.info("[ЦСУ] самодиагностика: все сущности отвечают штатно")

        elif operation == "motion_status":
            self.last_motion_status = data
            if data.get("target_reached"):
                self._append_event(
                    "INFO",
                    "Управление перемещением сообщило о достижении контрольной точки",
                )
