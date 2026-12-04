"""Протокол TCP: публичный RSA-ключ, зашифрованное сообщение и подтверждение."""
import base64
import hashlib
import hmac
import json
import secrets
import socket
import struct
import threading

from cypher.crc import crc32
from cypher.secure import rsa_wrap, rsa_unwrap, aes_cbc_encrypt, aes_cbc_decrypt
from cypher.chacha20 import chacha20_encrypt

MAX_IMAGE = 2 * 1024 * 1024
MAX_TEXT = 64 * 1024
MAX_FRAME = 8 * 1024 * 1024
TIMEOUT = 120


def _dump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')  # превратить в json


def _b64(data):  # закодировать в base64-строку
    return base64.b64encode(data).decode('ascii')


def _unb64(data):  # декодировать из base64-строки
    if not isinstance(data, str):
        raise ValueError('Ожидалась строка base64')
    return base64.b64decode(data, validate=True)


def _read_exact(sock, length):  # прочитать 65536 или меньше байт, которые придут по сокету
    chunks = bytearray()
    while len(chunks) < length:
        data = sock.recv(min(65536, length - len(chunks)))
        if not data:
            raise ConnectionError('Соединение неожиданно закрыто')
        chunks.extend(data)
    return bytes(chunks)


def send_frame(sock, obj):
    data = _dump(obj)
    if len(data) > MAX_FRAME:
        raise ValueError('Сообщение слишком велико')
    sock.sendall(struct.pack('!I', len(data)) + data)


def read_frame(sock):
    length = struct.unpack('!I', _read_exact(sock, 4))[0]
    if not 0 < length <= MAX_FRAME:
        raise ValueError('Неверная длина сообщения')
    value = json.loads(_read_exact(sock, length).decode('utf-8'))
    if not isinstance(value, dict):
        raise ValueError('Неверный формат сообщения')
    return value


def _validate_message(message):
    if not isinstance(message, dict):
        raise ValueError('Неверный формат содержимого')
    username, text, image = message.get('username'), message.get('text'), message.get('image')
    if not isinstance(username, str) or not username.strip() or len(username) > 64:  # проверка имени пользователя на длину и что это строка
        raise ValueError('Неверное имя пользователя')
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_TEXT:  # длины текста
        raise ValueError('Текст слишком велик или имеет неверный формат')
    raw_image = _unb64(image)  # превратить изображение в байты
    if len(raw_image) > MAX_IMAGE:  # размера изображения
        raise ValueError('Изображение слишком велико')
    if not text.strip() and not raw_image:  # на пустоту
        raise ValueError('Пустое сообщение')
    return {'username': username, 'text': text, 'image': raw_image}


def make_packet(username, text, image, algorithm, public_key):
    content = {'username': username, 'text': text, 'image': _b64(image)}
    _validate_message(content)
    payload = _dump(content)  # превратить в json
    plain = struct.pack('!I', crc32(payload)) + payload  # упаковать crc32 сумму и содержимое
    key = secrets.token_bytes(32)
    if algorithm == 'AES-256-CBC':
        iv = secrets.token_bytes(16)
        encrypted = aes_cbc_encrypt(plain, key, iv)  # если выбран блочный шифр AES, то закодировать им
    elif algorithm == 'ChaCha20':
        iv = secrets.token_bytes(12)
        encrypted = chacha20_encrypt(plain, key, iv)  # иначе поточным ChaCha20
    else:
        raise ValueError('Неизвестный алгоритм')
    mac = hmac.new(key, algorithm.encode('ascii') + iv + encrypted, hashlib.sha256).digest()  # сформировать содержимое для tcp-пакета
    return {'version': 1, 'algorithm': algorithm, 'key': _b64(rsa_wrap(key, public_key)),
            'iv': _b64(iv), 'data': _b64(encrypted), 'mac': _b64(mac)}


def open_packet(packet, private_key):  # аналогично отправке, но в обратном направлении. Получение пакета
    if packet.get('version') != 1:
        raise ValueError('Неподдерживаемая версия протокола')
    algorithm = packet.get('algorithm')
    if algorithm not in ('AES-256-CBC', 'ChaCha20'):
        raise ValueError('Неизвестный алгоритм')
    key = rsa_unwrap(_unb64(packet.get('key')), private_key)
    if len(key) != 32:
        raise ValueError('Неверная длина ключа')
    iv, encrypted, mac = (_unb64(packet.get(k)) for k in ('iv', 'data', 'mac'))
    expected = hmac.new(key, algorithm.encode('ascii') + iv + encrypted, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError('Ошибка проверки целостности HMAC')
    if algorithm == 'AES-256-CBC':
        plain = aes_cbc_decrypt(encrypted, key, iv)
    else:
        plain = chacha20_encrypt(encrypted, key, iv)
    if len(plain) < 4:
        raise ValueError('Неполное сообщение')
    crc = struct.unpack('!I', plain[:4])[0]
    if crc32(plain[4:]) != crc:
        raise ValueError('Ошибка проверки CRC')
    return _validate_message(json.loads(plain[4:].decode('utf-8')))


def send_message(host, port, username, text, image, algorithm):
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:  # через сокет подключиться к адресу:порту
        sock.settimeout(TIMEOUT)
        hello = read_frame(sock)  # прочитать приветствие после подключение
        if hello.get('version') != 1:
            raise ValueError('Несовместимый протокол')
        try:
            e, n = int(hello['e'], 16), int(hello['n'], 16)  # проверить совместимость ключей
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError('Неверный открытый ключ') from exc
        if e < 3 or e % 2 == 0 or not 2047 <= n.bit_length() <= 4096:
            raise ValueError('Недопустимый открытый ключ RSA')
        packet = make_packet(username, text, image, algorithm, (e, n))  # собрать TCP-пакет для отправки
        send_frame(sock, packet)  # отправить
        response = read_frame(sock)  # прочитать статус
        if response.get('status') != 'ok':
            raise ValueError('Получатель отклонил сообщение: ' + str(response.get('error', 'неизвестная ошибка')))


class MessageServer:
    def __init__(self, host, port, rsa, on_message, on_error):
        self.rsa, self.on_message, self.on_error = rsa, on_message, on_error
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # настройка сокета-слушателя
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.sock.bind((host, port))
            self.sock.listen(8)
            self.sock.settimeout(0.5)
        except Exception:
            self.sock.close()
            raise
        self.port = self.sock.getsockname()[1]
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)  # сохранение сокета-слушателя в отдельном потоке

    def start(self):
        self.thread.start()  # запуск потока с сокетом-слушателем

    def stop(self):
        self.stopped.set()
        self.sock.close()

    def _run(self):
        while not self.stopped.is_set():
            try:
                conn, address = self.sock.accept()  # если что-то пришло
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, address), daemon=True).start()  # обработать в _handle

    def _handle(self, conn, address):
        with conn:
            conn.settimeout(TIMEOUT)
            try:
                e, n = self.rsa.public_key
                send_frame(conn, {'version': 1, 'e': format(e, 'x'), 'n': format(n, 'x')})
                message = open_packet(read_frame(conn), self.rsa.private_key)
                self.on_message(message, address)  # если получили сообщение, вызвать _received из MainWindow (248)
                send_frame(conn, {'status': 'ok'})  # отправить ОК
            except Exception as exc:
                self.on_error(f'Ошибка приёма от {address[0]}: {exc}')
                try:
                    send_frame(conn, {'status': 'error', 'error': 'не удалось обработать сообщение'})
                except OSError:
                    pass
