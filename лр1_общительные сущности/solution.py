"""
Лабораторная работа №1 «Общительные сущности» (киберимунный подход, Mosquitto).
Решение заданий 2-5 на базе example.py.

Запуск:  1) mosquitto (брокер должен слушать localhost:1883)
         2) python solution.py
Остановка: Ctrl + C
"""
import logging
import time

import paho.mqtt.client as mqtt
import ujson as json

# =====================================================================
# ЗАДАНИЕ 4. Журналирование (logging): группы Info / Warning / Error,
# вывод и в консоль, и в файл events.log
# =====================================================================
LOG_FORMAT = '%(asctime)s | %(levelname)-7s | %(message)s'

logger = logging.getLogger('cyberimmunity')
logger.setLevel(logging.INFO)
logger.handlers.clear()

console_handler = logging.StreamHandler()                          # -> консоль
console_handler.setFormatter(logging.Formatter(LOG_FORMAT))
file_handler = logging.FileHandler('events.log', encoding='utf-8')  # -> файл-журнал
file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
logger.addHandler(console_handler)
logger.addHandler(file_handler)

# =====================================================================
# ЗАДАНИЯ 2 и 5. Политика безопасности + режимы работы
# =====================================================================
# Режимы работы системы (флаг) — шаблоны политик:
#   0 - обычный: A <-> B обмениваются string_message
#   1 - все сообщения от ServiceA запрещены (B -> A по-прежнему можно)
#   2 - "блокировка": разрешён только change_mode (чтобы можно было выйти из режима)
# Во всех режимах ServiceB может отправлять change_mode сущности C -
# это "канал управления", иначе из режима 1/2 нельзя было бы выйти.
POLICY_TEMPLATES = {
    0: {('ServiceA', 'ServiceB', 'string_message'),
        ('ServiceB', 'ServiceA', 'string_message'),   # ЗАДАНИЕ 2: B -> A
        ('ServiceB', 'ServiceC', 'change_mode')},
    1: {('ServiceB', 'ServiceA', 'string_message'),
        ('ServiceB', 'ServiceC', 'change_mode')},
    2: {('ServiceB', 'ServiceC', 'change_mode')},
}

# текущее состояние системы (флаг режима работы)
system_state = {'mode': 0}


def check_policies(message) -> bool:
    """Проверка сообщения на соответствие ТЕКУЩЕЙ политике безопасности."""
    rule = (message['sender'], message['destination'], message['operation'])
    return rule in POLICY_TEMPLATES[system_state['mode']]


# =====================================================================
# Сущность-сервис
# =====================================================================
class MQTT_service:
    def __init__(self, name, broker_host='localhost', broker_port=1883):
        self.name = name
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=name)
        self.client.on_connect = self.on_connect
        self.client.on_message = self.on_message
        self.broker_host = broker_host
        self.broker_port = broker_port

    def on_connect(self, client, user_data, flags, rc, properties=None) -> None:
        if rc == 0:
            logger.info(f'{self.name} подключен к Mosquitto с кодом [{rc}]')
        else:
            logger.error(f'{self.name} не подключен. Код ошибки - [{rc}]')

    def on_message(self, client, user_data, msg) -> None:
        try:
            payload = json.loads(msg.payload.decode())
            sender = payload['sender']
            data = payload['data']
            destination = payload['destination']
            if destination == self.name:
                self.handle_message(sender, payload['operation'], data, msg.topic)
        except Exception as e:
            logger.error(f'[{self.name}] ошибка при обработке сообщения - {e}')

    def handle_message(self, sender, operation, data, topic) -> None:
        """Обработка сообщения, адресованного этой сущности (у C переопределена)."""
        logger.info(f'[{self.name}] получил сообщение от [{sender}] через топик [{topic}]: [{data}]')

    def send_message(self, topic, data, destination, operation='string_message') -> None:
        message = {
            'sender': self.name,
            'destination': destination,
            'data': data,
            'timestamp': time.time(),
            'operation': operation,
        }
        logger.info(f'[{self.name}] пытается отправить сообщение [{message}]')
        if check_policies(message):
            self.client.publish(topic, json.dumps(message))
            logger.info(f'[{self.name}] отправил [{operation}] для [{destination}] в [{topic}]: [{data}]')
        else:
            logger.warning(f'[{self.name}] НЕ смог отправить [{operation}] для [{destination}]: '
                           f'нарушение политики безопасности (режим {system_state["mode"]})')

    def start(self, topics) -> None:
        self.client.connect(self.broker_host, self.broker_port, 60)
        for topic in topics:
            self.client.subscribe(topic)
            logger.info(f'[{self.name}] подписался на топик [{topic}]')
        self.client.loop_start()

    def stop(self) -> None:
        self.client.loop_stop()
        self.client.disconnect()


# =====================================================================
# ЗАДАНИЕ 5. Сущность C: принимает ТОЛЬКО операцию change_mode
# =====================================================================
class ServiceC(MQTT_service):
    def handle_message(self, sender, operation, data, topic) -> None:
        if operation != 'change_mode':
            logger.warning(f'[{self.name}] отклонил сообщение от [{sender}]: '
                           f'операция [{operation}] не поддерживается (разрешена только change_mode)')
            return
        try:
            new_mode = int(data)
            if new_mode not in POLICY_TEMPLATES:
                raise ValueError(f'нет шаблона политики для режима {new_mode}')
        except (ValueError, TypeError) as e:
            logger.error(f'[{self.name}] неверный режим работы: {e}')
            return
        old_mode = system_state['mode']
        system_state['mode'] = new_mode      # переконфигурация политики безопасности
        logger.info(f'[{self.name}] по запросу [{sender}] режим изменён: {old_mode} -> {new_mode}')


# =====================================================================
# ЗАДАНИЕ 3. Цикл общения + выход по Ctrl+C
# =====================================================================
def run_system() -> None:
    service_a = MQTT_service(name='ServiceA')
    service_b = MQTT_service(name='ServiceB')
    service_c = ServiceC(name='ServiceC')
    services = [service_a, service_b, service_c]
    topic = 'network'

    for s in services:
        s.start([topic])

    time.sleep(2)  # дать сервисам подключиться
    logger.info('Система запущена. Для остановки нажмите Ctrl+C')

    tick = 0
    try:
        while True:
            tick += 1
            logger.info(f'--- итерация {tick}, режим работы {system_state["mode"]} ---')

            service_a.send_message(topic, f'Привет от ServiceA (#{tick})', 'ServiceB')
            time.sleep(1)
            service_b.send_message(topic, f'Ответ от ServiceB (#{tick})', 'ServiceA')   # задание 2
            time.sleep(1)

            # демонстрация задания 5: каждые несколько итераций переключаем режим
            if tick == 3:
                service_b.send_message(topic, 1, 'ServiceC', operation='change_mode')
            elif tick == 5:
                service_b.send_message(topic, 2, 'ServiceC', operation='change_mode')
            elif tick == 7:
                service_b.send_message(topic, 0, 'ServiceC', operation='change_mode')
            elif tick == 4:
                # попытка отправить C постороннюю операцию -> блокируется политикой
                service_a.send_message(topic, 'взлом', 'ServiceC')

            time.sleep(3)   # итого цикл ~5 секунд
    except KeyboardInterrupt:
        logger.warning('Получен сигнал Ctrl+C - остановка системы')
    finally:
        for s in services:
            s.stop()
        logger.info('Работа завершена')


if __name__ == '__main__':
    run_system()
