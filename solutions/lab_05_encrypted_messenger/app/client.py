"""Клиент мессенджера: E2E-шифрование (X25519 + HKDF + AES-256-GCM) и зашифрованная резервная копия чата.
Запуск: python client.py <имя> [хост] [порт]"""
import base64
import getpass
import hashlib
import json
import os
import socket
import sys
import threading
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CHATBK1"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


def fingerprint(pub_raw: bytes) -> str:
    h = hashlib.sha256(pub_raw).hexdigest()[:16]
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


# ---------- резервная копия ----------
def derive_backup_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password.encode("utf-8"))


def save_backup(path: str, password: str, history: list) -> None:
    salt, nonce = os.urandom(16), os.urandom(12)
    data = json.dumps(history, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(derive_backup_key(password, salt)).encrypt(nonce, data, MAGIC)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(MAGIC + salt + nonce + ct)
    os.replace(tmp, path)


def load_backup(path: str, password: str) -> list:
    raw = open(path, "rb").read()
    if raw[:len(MAGIC)] != MAGIC:
        raise ValueError("файл не является резервной копией чата")
    salt, nonce, ct = raw[7:23], raw[23:35], raw[35:]
    data = AESGCM(derive_backup_key(password, salt)).decrypt(nonce, ct, MAGIC)
    return json.loads(data.decode("utf-8"))


# ---------- клиент ----------
class Client:
    def __init__(self, name, host, port):
        self.name = name
        self.host, self.port = host, port
        self.priv = X25519PrivateKey.generate()
        self.pub_raw = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = {}      # имя собеседника -> AES-ключ
        self.peer = None    # текущий собеседник
        self.history = []
        self.password = ""
        self.backup_path = f"backup_{name}.bin"
        self.lock = threading.Lock()

    def now(self):
        return datetime.now().strftime("%H:%M:%S")

    def setup_backup(self):
        if os.path.exists(self.backup_path):
            self.password = getpass.getpass(f"Пароль от резервной копии {self.backup_path}: ")
            try:
                self.history = load_backup(self.backup_path, self.password)
            except (InvalidTag, ValueError):
                print("[ОШИБКА] Неверный пароль или файл повреждён. Выход.")
                sys.exit(1)
            print(f"[БЭКАП] Загружена история: {len(self.history)} сообщений")
            for m in self.history:
                arrow = "->" if m["dir"] == "out" else "<-"
                print(f"  {m['time']} {arrow} {m['peer']}: {m['text']}")
        else:
            while True:
                p1 = getpass.getpass("Придумайте пароль для резервной копии чата: ")
                p2 = getpass.getpass("Повторите пароль: ")
                if p1 and p1 == p2:
                    self.password = p1
                    break
                print("[ОШИБКА] Пароли не совпали или пусты, повторите.")
            save_backup(self.backup_path, self.password, self.history)
            print(f"[БЭКАП] Создан файл {self.backup_path}")

    def record(self, direction, peer, text):
        with self.lock:
            self.history.append({"time": self.now(), "dir": direction, "peer": peer, "text": text})
            save_backup(self.backup_path, self.password, self.history)

    def send_raw(self, obj):
        self.sock.sendall((json.dumps(obj) + "\n").encode("utf-8"))

    def make_key(self, peer_name, peer_pub_b64):
        peer_raw = b64d(peer_pub_b64)
        shared = self.priv.exchange(X25519PublicKey.from_public_bytes(peer_raw))
        salt = b"".join(sorted([self.pub_raw, peer_raw]))
        self.keys[peer_name] = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                                    info=b"chat-v1").derive(shared)
        return peer_raw

    def receive_loop(self):
        for line in self.rfile:
            msg = json.loads(line)
            t = msg["type"]
            if t == "peer":
                peer_raw = self.make_key(msg["name"], msg["pub"])
                self.peer = msg["name"]
                print(f"\n[СЕТЬ] '{msg['name']}' в сети. Отпечаток его ключа: {fingerprint(peer_raw)}")
                print("[СЕТЬ] Сверьте отпечаток с собеседником по другому каналу!")
            elif t == "gone":
                self.keys.pop(msg["name"], None)
                print(f"\n[СЕТЬ] '{msg['name']}' вышел из чата")
            elif t == "error":
                print(f"\n[СЕРВЕР] {msg['text']}")
            elif t == "msg":
                sender = msg["from"]
                try:
                    aad = f"{sender}->{self.name}".encode()
                    text = AESGCM(self.keys[sender]).decrypt(b64d(msg["nonce"]), b64d(msg["ct"]), aad).decode()
                except (InvalidTag, KeyError):
                    print(f"\n[ВНИМАНИЕ] Сообщение от '{sender}' не прошло проверку подлинности и отброшено")
                    continue
                print(f"\n{self.now()} <- {sender}: {text}")
                self.record("in", sender, text)
        print("\n[СЕТЬ] Соединение с сервером закрыто")
        os._exit(0)

    def run(self):
        self.setup_backup()
        self.sock = socket.create_connection((self.host, self.port))
        self.rfile = self.sock.makefile("r", encoding="utf-8")
        print(f"[КЛИЕНТ] Подключён к {self.host}:{self.port} как '{self.name}'")
        print(f"[КЛИЕНТ] Отпечаток вашего ключа: {fingerprint(self.pub_raw)}")
        self.send_raw({"type": "hello", "name": self.name, "pub": b64e(self.pub_raw)})
        threading.Thread(target=self.receive_loop, daemon=True).start()
        print("Команды: /to <имя> - выбрать собеседника, /quit - выход. Остальной текст отправляется собеседнику.")
        try:
            while True:
                text = input()
                if text == "/quit":
                    break
                if text.startswith("/to "):
                    self.peer = text[4:].strip()
                    print(f"[КЛИЕНТ] Собеседник: {self.peer}")
                    continue
                if not text.strip():
                    continue
                if not self.peer or self.peer not in self.keys:
                    print("[КЛИЕНТ] Нет собеседника в сети")
                    continue
                nonce = os.urandom(12)
                aad = f"{self.name}->{self.peer}".encode()
                ct = AESGCM(self.keys[self.peer]).encrypt(nonce, text.encode(), aad)
                self.send_raw({"type": "msg", "to": self.peer, "nonce": b64e(nonce), "ct": b64e(ct)})
                print(f"{self.now()} -> {self.peer}: {text}")
                self.record("out", self.peer, text)
        except (EOFError, KeyboardInterrupt):
            pass
        self.sock.close()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Использование: python client.py <имя> [хост] [порт]")
        sys.exit(1)
    Client(sys.argv[1],
           sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1",
           int(sys.argv[3]) if len(sys.argv) > 3 else 5000).run()
