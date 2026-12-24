"""Программа передачи данных (сервер-посредник) для мессенджера.
Принимает подключения клиентов, пересылает зашифрованные сообщения и ведёт журнал server.log.
Содержимое сообщений сервер НЕ видит (оно шифруется на клиентах), в журнал пишется только метаданные."""
import asyncio
import json
import logging
import sys

HOST = "127.0.0.1"
PORT = 5000

log = logging.getLogger("server")
log.setLevel(logging.INFO)
fmt = logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s")
file_handler = logging.FileHandler("server.log", encoding="utf-8")
file_handler.setFormatter(fmt)
console_handler = logging.StreamHandler(sys.stdout)
console_handler.setFormatter(fmt)
log.addHandler(file_handler)
log.addHandler(console_handler)

clients = {}  # имя -> {"writer": writer, "pub": публичный ключ (base64)}


async def send(writer, obj):
    writer.write((json.dumps(obj) + "\n").encode("utf-8"))
    await writer.drain()


async def handle(reader, writer):
    addr = writer.get_extra_info("peername")
    name = None
    log.info("CONNECT   новое соединение с %s:%s", addr[0], addr[1])
    try:
        async for line in reader:
            try:
                msg = json.loads(line.decode("utf-8"))
                kind = msg["type"]
            except (ValueError, KeyError):
                log.warning("BAD_DATA  от %s:%s получены некорректные данные", addr[0], addr[1])
                continue

            if kind == "hello":
                new_name = str(msg.get("name", "")).strip()
                if not new_name or new_name in clients:
                    log.warning("REJECT    имя '%s' пустое или уже занято (%s:%s)", new_name, addr[0], addr[1])
                    await send(writer, {"type": "error", "text": "имя занято или пустое"})
                    break
                name = new_name
                clients[name] = {"writer": writer, "pub": msg["pub"]}
                log.info("REGISTER  клиент '%s' зарегистрирован, онлайн: %s", name, sorted(clients))
                for other, info in clients.items():
                    if other != name:
                        await send(writer, {"type": "peer", "name": other, "pub": info["pub"]})
                        await send(info["writer"], {"type": "peer", "name": name, "pub": msg["pub"]})

            elif kind == "msg" and name:
                to = msg.get("to")
                if to in clients:
                    # поле "from" ставит сервер, подделать отправителя нельзя
                    out = {"type": "msg", "from": name, "nonce": msg["nonce"], "ct": msg["ct"]}
                    await send(clients[to]["writer"], out)
                    log.info("FORWARD   %s -> %s, размер шифртекста %d симв.", name, to, len(msg["ct"]))
                else:
                    log.warning("NO_PEER   %s -> %s: получатель не в сети", name, to)
                    await send(writer, {"type": "error", "text": f"'{to}' не в сети"})
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        if name and clients.get(name, {}).get("writer") is writer:
            del clients[name]
            log.info("DISCONNECT клиент '%s' отключился, онлайн: %s", name, sorted(clients))
            for info in clients.values():
                try:
                    await send(info["writer"], {"type": "gone", "name": name})
                except ConnectionError:
                    pass
        writer.close()


async def main():
    server = await asyncio.start_server(handle, HOST, PORT, limit=1 << 20)
    log.info("START     сервер запущен на %s:%d", HOST, PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("STOP      сервер остановлен")
