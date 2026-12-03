import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cypher.aes import AES
from cypher.chacha20 import (chacha20_encrypt, test_rfc8439_2_3_2_block,
                             test_rfc8439_2_4_2_encrypt)
from cypher.crc import crc32
from cypher.rsa import RSA
from cypher.secure import aes_cbc_encrypt, aes_cbc_decrypt, rsa_wrap, rsa_unwrap
from db.db_handler import DBHandler
from network.transport import MessageServer, make_packet, open_packet, send_message


class CryptoTests(unittest.TestCase):
    def test_aes_vectors(self):
        plain = bytes.fromhex('00112233445566778899aabbccddeeff')
        vectors = [(128, '000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'),
                   (192, '000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191'),
                   (256, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', '8ea2b7ca516745bfeafc49904b496089')]
        for bits, k, expected in vectors:
            cipher = AES(bits)
            key = list(bytes.fromhex(k))
            encrypted = bytes(cipher.encrypt(list(plain), key))
            self.assertEqual(encrypted.hex(), expected)
            self.assertEqual(bytes(cipher.decrypt(list(encrypted), key)), plain)

    def test_aes_cbc_vector_and_padding(self):
        key = bytes.fromhex('603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4')
        iv = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        plain = bytes.fromhex('6bc1bee22e409f96e93d7e117393172a')
        ciphertext = aes_cbc_encrypt(plain, key, iv)
        self.assertEqual(ciphertext[:16].hex(), 'f58c4c04d6e5f1ba779eabfb5f7bfbd6')
        self.assertEqual(aes_cbc_decrypt(ciphertext, key, iv), plain)
        for value in (b'', b'abc', bytes(range(80))):
            self.assertEqual(aes_cbc_decrypt(aes_cbc_encrypt(value, key, iv), key, iv), value)
        with self.assertRaises(ValueError):
            aes_cbc_decrypt(b'bad', key, iv)

    def test_chacha_rfc(self):
        test_rfc8439_2_3_2_block()
        test_rfc8439_2_4_2_encrypt()
        with self.assertRaises(ValueError):
            chacha20_encrypt(b'text', bytes(32))

    def test_crc_variant(self):
        # CRC-32/MPEG-2 (the variant used by this repository).
        self.assertEqual(crc32(b'123456789'), 0x0376e6e7)


class DatabaseTests(unittest.TestCase):
    def test_registration_and_authentication(self):
        with tempfile.TemporaryDirectory() as d:
            db = DBHandler(Path(d) / 'users.db')
            self.assertEqual(db.register_user(' Алиса ', 'пароль'), 'Алиса')
            self.assertTrue(db.check_user('Алиса', 'пароль'))
            self.assertFalse(db.check_user('Алиса', 'wrong'))
            self.assertFalse(db.check_user('nobody', 'пароль'))
            with self.assertRaises(ValueError):
                db.register_user('Алиса', 'another')
            with self.assertRaises(ValueError):
                db.register_user('', 'pw')
            self.assertNotIn('пароль'.encode(), (Path(d) / 'users.db').read_bytes())


class NetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.rsa = RSA(cls.temp.name)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_key_reload_and_oaep(self):
        other = RSA(self.temp.name)
        self.assertEqual(self.rsa.public_key, other.public_key)
        data = os.urandom(32)
        wrapped = rsa_wrap(data, self.rsa.public_key)
        self.assertEqual(rsa_unwrap(wrapped, self.rsa.private_key), data)
        with self.assertRaises(ValueError):
            rsa_unwrap(wrapped[:-1], self.rsa.private_key)

    def test_packets_and_tampering(self):
        for algorithm in ('AES-256-CBC', 'ChaCha20'):
            packet = make_packet('Алиса', 'Привет!', b'P6\n1 1\n255\n\x01\x02\x03', algorithm, self.rsa.public_key)
            result = open_packet(packet, self.rsa.private_key)
            self.assertEqual(result['username'], 'Алиса')
            self.assertEqual(result['text'], 'Привет!')
            self.assertEqual(result['image'], b'P6\n1 1\n255\n\x01\x02\x03')
            broken = dict(packet)
            raw = bytearray(base64.b64decode(broken['data']))
            raw[0] ^= 1
            broken['data'] = base64.b64encode(raw).decode()
            with self.assertRaises(ValueError):
                open_packet(broken, self.rsa.private_key)

    def test_crc_rejected_even_with_valid_mac(self):
        packet = make_packet('A', 'hello', b'', 'ChaCha20', self.rsa.public_key)
        key = rsa_unwrap(base64.b64decode(packet['key']), self.rsa.private_key)
        iv = base64.b64decode(packet['iv'])
        encrypted = bytearray(base64.b64decode(packet['data']))
        encrypted[0] ^= 1  # damage the encrypted CRC, not the payload
        packet['data'] = base64.b64encode(encrypted).decode()
        packet['mac'] = base64.b64encode(hmac.new(key, b'ChaCha20' + iv + encrypted, hashlib.sha256).digest()).decode()
        with self.assertRaisesRegex(ValueError, 'CRC'):
            open_packet(packet, self.rsa.private_key)

    def test_tcp_delivery(self):
        received = []
        errors = []
        event = threading.Event()
        def on_message(message, address):
            received.append(message)
            event.set()
        server = MessageServer('127.0.0.1', 0, self.rsa, on_message, errors.append)
        server.start()
        try:
            for alg in ('AES-256-CBC', 'ChaCha20'):
                send_message('127.0.0.1', server.port, 'Alice', 'Тест', b'P3\n1 1\n255\n255 0 0\n', alg)
            self.assertTrue(event.wait(2))
            self.assertEqual(len(received), 2)
            self.assertEqual(received[0]['text'], 'Тест')
            self.assertEqual(received[1]['image'], b'P3\n1 1\n255\n255 0 0\n')
            self.assertEqual(errors, [])
        finally:
            server.stop()


if __name__ == '__main__':
    unittest.main()
