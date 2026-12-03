"""Учебная реализация RSA-OAEP/SHA-256, AES-CBC и упаковки сообщений."""
import hashlib
import hmac
import secrets

from cypher.aes import AES
from cypher.chacha20 import chacha20_encrypt


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _mgf1(seed, length):
    return b''.join(hashlib.sha256(seed + i.to_bytes(4, 'big')).digest() for i in range((length + 31) // 32))[:length]


def rsa_wrap(message, public_key):
    e, n = public_key
    size = (n.bit_length() + 7) // 8
    if len(message) > size - 66:
        raise ValueError('RSA-ключ слишком короткий')
    digest = hashlib.sha256(b'').digest()
    db = digest + bytes(size - len(message) - 66) + b'\x01' + message
    seed = secrets.token_bytes(32)
    masked_db = _xor(db, _mgf1(seed, size - 33))
    masked_seed = _xor(seed, _mgf1(masked_db, 32))
    encoded = b'\x00' + masked_seed + masked_db
    return pow(int.from_bytes(encoded, 'big'), e, n).to_bytes(size, 'big')


def rsa_unwrap(ciphertext, private_key):
    d, n = private_key
    size = (n.bit_length() + 7) // 8
    if len(ciphertext) != size or size < 66 or int.from_bytes(ciphertext, 'big') >= n:
        raise ValueError('Некорректный RSA-блок')
    encoded = pow(int.from_bytes(ciphertext, 'big'), d, n).to_bytes(size, 'big')
    seed = _xor(encoded[1:33], _mgf1(encoded[33:], 32))
    db = _xor(encoded[33:], _mgf1(seed, size - 33))
    digest = hashlib.sha256(b'').digest()
    if encoded[0] != 0 or not hmac.compare_digest(db[:32], digest):
        raise ValueError('Ошибка RSA-OAEP')
    rest = db[32:]
    index = rest.find(b'\x01')
    if index < 0 or any(rest[:index]):
        raise ValueError('Ошибка RSA-OAEP')
    return rest[index + 1:]


def aes_cbc_encrypt(data, key, iv):
    if len(key) != 32 or len(iv) != 16:
        raise ValueError('Неверный ключ или IV AES')
    padding = 16 - len(data) % 16
    data += bytes([padding]) * padding
    cipher, prev, output = AES(256), iv, bytearray()
    for i in range(0, len(data), 16):
        prev = bytes(cipher.encrypt(list(_xor(data[i:i+16], prev)), list(key)))
        output.extend(prev)
    return bytes(output)


def aes_cbc_decrypt(data, key, iv):
    if len(key) != 32 or len(iv) != 16 or not data or len(data) % 16:
        raise ValueError('Неверные параметры AES')
    cipher, prev, output = AES(256), iv, bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        output.extend(_xor(bytes(cipher.decrypt(list(block), list(key))), prev))
        prev = block
    padding = output[-1]
    if not 1 <= padding <= 16 or output[-padding:] != bytes([padding]) * padding:
        raise ValueError('Неверное дополнение AES')
    return bytes(output[:-padding])
