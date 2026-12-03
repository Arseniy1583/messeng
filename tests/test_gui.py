"""Headless integration test of two GUI instances and a real TCP connection."""
import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

import importlib.util
if importlib.util.find_spec('PyQt5') is None:
    QApplication = None
else:
    from PyQt5.QtWidgets import QApplication
    from gui.main_window import MesMainWindow

from cypher.rsa import RSA


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@unittest.skipIf(QApplication is None, 'PyQt5 не установлен')
class GuiTests(unittest.TestCase):
    def test_two_windows_authorized_to_anonymous(self):
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as temp:
            rsa = RSA(temp + '/key')
            with patch('gui.main_window.RSA', return_value=rsa), patch.object(MesMainWindow, 'login'):
                receiver = MesMainWindow(data_dir=temp + '/receiver', port=free_port())
                sender = MesMainWindow(data_dir=temp + '/sender', port=free_port())
                try:
                    deadline = time.monotonic() + 10
                    while (not receiver.server or not sender.server) and time.monotonic() < deadline:
                        app.processEvents()
                        time.sleep(.01)
                    self.assertIsNotNone(receiver.server)
                    self.assertFalse(receiver.send_button.isEnabled())
                    sender.username = sender.db.register_user('Алиса', 'secret')
                    sender._update_user()
                    self.assertTrue(sender.send_button.isEnabled())
                    sender.host.setText('127.0.0.1')
                    sender.peer_port.setValue(receiver.server.port)
                    sender.text.setPlainText('Привет из окна')
                    sender.image_data = b'P3\n1 1\n255\n255 0 0\n'
                    sender.send()
                    deadline = time.monotonic() + 10
                    while receiver.messages.count() < 2 and time.monotonic() < deadline:
                        app.processEvents()
                        time.sleep(.01)
                    self.assertEqual(receiver.messages.count(), 2)
                    self.assertIn('Алиса', receiver.messages.itemAt(0).widget().title())
                    self.assertFalse(receiver.send_button.isEnabled())
                finally:
                    receiver.close()
                    sender.close()
                    app.processEvents()
