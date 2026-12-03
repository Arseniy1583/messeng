import threading
import sqlite3
from pathlib import Path

from PyQt5.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt5.QtGui import QImage, QPixmap
from PyQt5.QtWidgets import (QComboBox, QDialog, QFileDialog, QFormLayout, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit,
    QPushButton, QScrollArea, QSpinBox, QVBoxLayout, QWidget)

from cypher.rsa import RSA
from db.db_handler import DBHandler
from gui.login_dialog import LoginDialog
from network.transport import MAX_IMAGE, MAX_TEXT, MessageServer, send_message


class Signals(QObject):
    ready = pyqtSignal(object)
    received = pyqtSignal(object, object)
    error = pyqtSignal(str)
    sent = pyqtSignal(object)
    send_failed = pyqtSignal(str)


class MesMainWindow(QMainWindow):
    def __init__(self, parent=None, data_dir=None, port=5000):
        super().__init__(parent)
        self.setWindowTitle('Mesenj — обмен сообщениями')
        self.resize(950, 750)
        self.data_dir = Path(data_dir or Path.home() / '.mesenj').expanduser().resolve()
        self.db = DBHandler(self.data_dir / 'users.sqlite3')
        self.username = None
        self.sending = False
        self.image_data = b''
        self.rsa = None
        self.server = None
        self.closing = False
        self.signals = Signals(self)
        self.signals.ready.connect(self._rsa_ready)
        self.signals.received.connect(self._received)
        self.signals.error.connect(self._error)
        self.signals.sent.connect(self._sent)
        self.signals.send_failed.connect(self._send_failed)
        self._build_ui(port)
        self._update_user()
        threading.Thread(target=self._load_keys, daemon=True).start()
        QTimer.singleShot(0, self.login)

    def _build_ui(self, port):
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        auth_row = QHBoxLayout()
        self.user_label = QLabel()
        auth_button = QPushButton('Войти / создать аккаунт')
        auth_button.clicked.connect(self.login)
        logout = QPushButton('Выйти')
        logout.clicked.connect(self.logout)
        auth_row.addWidget(self.user_label, 1)
        auth_row.addWidget(auth_button)
        auth_row.addWidget(logout)
        layout.addLayout(auth_row)

        settings = QGroupBox('Соединение')
        form = QFormLayout(settings)
        listener = QHBoxLayout()
        self.listen_port = QSpinBox()
        self.listen_port.setRange(1, 65535)
        self.listen_port.setValue(port)
        self.listen_button = QPushButton('Запустить приём')
        self.listen_button.setEnabled(False)
        self.listen_button.clicked.connect(self.start_listener)
        self.listen_status = QLabel('Подготовка RSA-ключа…')
        listener.addWidget(self.listen_port)
        listener.addWidget(self.listen_button)
        listener.addWidget(self.listen_status, 1)
        form.addRow('Локальный порт:', listener)
        peer = QHBoxLayout()
        self.host = QLineEdit('127.0.0.1')
        self.host.setPlaceholderText('IP-адрес или имя компьютера')
        self.peer_port = QSpinBox()
        self.peer_port.setRange(1, 65535)
        self.peer_port.setValue(5001 if port == 5000 else 5000)
        peer.addWidget(self.host, 1)
        peer.addWidget(QLabel('Порт:'))
        peer.addWidget(self.peer_port)
        form.addRow('Получатель:', peer)
        self.algorithm = QComboBox()
        self.algorithm.addItems(['AES-256-CBC', 'ChaCha20'])
        form.addRow('Шифр:', self.algorithm)
        layout.addWidget(settings)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        container = QWidget()
        self.messages = QVBoxLayout(container)
        self.messages.addStretch()
        self.scroll.setWidget(container)
        layout.addWidget(self.scroll, 1)

        self.text = QPlainTextEdit()
        self.text.setPlaceholderText('Текст сообщения…')
        self.text.setMaximumHeight(100)
        layout.addWidget(self.text)
        image_row = QHBoxLayout()
        attach = QPushButton('Открыть изображение…')
        attach.clicked.connect(self.select_image)
        clear_image = QPushButton('Убрать изображение')
        clear_image.clicked.connect(self.clear_image)
        self.image_label = QLabel('Изображение не выбрано')
        self.send_button = QPushButton('Отправить')
        self.send_button.clicked.connect(self.send)
        image_row.addWidget(attach)
        image_row.addWidget(clear_image)
        image_row.addWidget(self.image_label, 1)
        image_row.addWidget(self.send_button)
        layout.addLayout(image_row)
        self.statusBar().showMessage('Получение доступно без входа.')

    def _load_keys(self):
        try:
            # SQLite serialises first-time key creation across local instances.
            self.data_dir.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(self.data_dir / 'keys-init.sqlite3', timeout=180) as lock:
                lock.execute('BEGIN EXCLUSIVE')
                rsa = RSA(str(self.data_dir / 'keys'))
            self.signals.ready.emit(rsa)
        except Exception as exc:
            self.signals.error.emit(f'Не удалось подготовить RSA-ключи: {exc}')

    def _rsa_ready(self, rsa):
        if self.closing:
            return
        self.rsa = rsa
        self.listen_button.setEnabled(True)
        self.start_listener()

    def start_listener(self):
        if not self.rsa:
            return
        port = self.listen_port.value()
        if self.server and self.server.port == port:
            return
        try:
            server = MessageServer('0.0.0.0', port, self.rsa,
                                   self.signals.received.emit, self.signals.error.emit)
            server.start()
        except OSError as exc:
            QMessageBox.warning(self, 'Ошибка приёма', f'Не удалось открыть порт {port}: {exc}')
            return
        if self.server:
            self.server.stop()
        self.server = server
        self.listen_status.setText(f'Приём на порту {server.port}')

    def login(self):
        dialog = LoginDialog(self, self.db)
        if dialog.exec_() == QDialog.Accepted:
            self.username = dialog.username
            self._update_user()

    def logout(self):
        self.username = None
        self._update_user()

    def _update_user(self):
        self.user_label.setText(f'Пользователь: {self.username}' if self.username else 'Анонимный режим — только приём')
        self.send_button.setEnabled(bool(self.username) and not self.sending)

    def select_image(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Открыть изображение', '', 'Изображения (*.ppm *.jpg *.jpeg);;PPM (*.ppm);;JPEG (*.jpg *.jpeg)')
        if not path:
            return
        try:
            with open(path, 'rb') as f:
                data = f.read(MAX_IMAGE + 1)
            if len(data) > MAX_IMAGE:
                raise ValueError('Максимальный размер изображения — 2 МиБ.')
            image = QImage.fromData(data)
            if image.isNull():
                raise ValueError('Не удалось открыть изображение.')
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, 'Ошибка изображения', str(exc))
            return
        self.image_data = data
        self.image_label.setText(Path(path).name)
        self._show_image(image, 'Просмотр изображения')

    def clear_image(self):
        self.image_data = b''
        self.image_label.setText('Изображение не выбрано')

    def _show_image(self, image, title):
        dialog = QDialog(self)
        dialog.setWindowTitle(title)
        dialog.resize(800, 600)
        layout = QVBoxLayout(dialog)
        scroll = QScrollArea()
        label = QLabel()
        label.setPixmap(QPixmap.fromImage(image))
        scroll.setWidget(label)
        layout.addWidget(scroll)
        dialog.exec_()

    def send(self):
        if not self.username:
            QMessageBox.warning(self, 'Вход', 'Для отправки необходимо войти.')
            return
        text, image, username = self.text.toPlainText(), self.image_data, self.username
        host, port, algorithm = self.host.text().strip(), self.peer_port.value(), self.algorithm.currentText()
        if not host:
            QMessageBox.warning(self, 'Адрес', 'Укажите адрес получателя.')
            return
        if not text.strip() and not image:
            QMessageBox.warning(self, 'Сообщение', 'Введите текст или выберите изображение.')
            return
        if len(text.encode('utf-8')) > MAX_TEXT:
            QMessageBox.warning(self, 'Сообщение', 'Максимальный размер текста — 64 КиБ в UTF-8.')
            return
        self.sending = True
        self._update_user()
        self.statusBar().showMessage('Отправка…')
        def worker():
            try:
                send_message(host, port, username, text, image, algorithm)
                self.signals.sent.emit({'username': username, 'text': text, 'image': image})
            except Exception as exc:
                self.signals.send_failed.emit(str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def _sent(self, message):
        self.sending = False
        self._update_user()
        self._add_message(message, 'Отправлено')
        # Не стираем новые данные, введённые во время отправки.
        if self.text.toPlainText() == message['text']:
            self.text.clear()
        if self.image_data == message['image']:
            self.clear_image()
        self.statusBar().showMessage('Сообщение доставлено.', 5000)

    def _send_failed(self, error):
        self.sending = False
        self._update_user()
        self.statusBar().showMessage('Ошибка отправки.', 5000)
        QMessageBox.warning(self, 'Ошибка отправки', error)

    def _received(self, message, address):
        self._add_message(message, f'Получено от {address[0]}')
        self.statusBar().showMessage('Получено новое сообщение.', 5000)

    def _add_message(self, message, direction):
        box = QGroupBox(f"{direction} · {message['username']}")
        layout = QVBoxLayout(box)
        if message['text']:
            label = QLabel(message['text'])
            label.setTextFormat(Qt.PlainText)
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.TextSelectableByMouse)
            layout.addWidget(label)
        if message['image']:
            image = QImage.fromData(message['image'])
            if image.isNull():
                layout.addWidget(QLabel('Не удалось отобразить полученное изображение.'))
            else:
                thumb = QLabel()
                thumb.setPixmap(QPixmap.fromImage(image).scaled(320, 240, Qt.KeepAspectRatio, Qt.SmoothTransformation))
                layout.addWidget(thumb)
                view = QPushButton('Открыть изображение')
                view.clicked.connect(lambda checked=False, img=image: self._show_image(img, 'Полученное изображение'))
                layout.addWidget(view)
        self.messages.insertWidget(self.messages.count() - 1, box)
        QTimer.singleShot(0, lambda: self.scroll.verticalScrollBar().setValue(self.scroll.verticalScrollBar().maximum()))

    def _error(self, message):
        self.statusBar().showMessage(message, 15000)
        if not self.rsa:
            self.listen_status.setText('Ошибка подготовки ключа')
            QMessageBox.warning(self, 'Ошибка', message)

    def closeEvent(self, event):
        self.closing = True
        if self.server:
            self.server.stop()
        super().closeEvent(event)
