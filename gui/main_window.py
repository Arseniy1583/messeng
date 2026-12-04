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


class MesMainWindow(QMainWindow):  # наследуется от QMainWindow, то есть сверху будут кнопки типа File, Help и прочие, заголовок
    def __init__(self, parent=None, data_dir=None, port=5000):
        super().__init__(parent)
        self.setWindowTitle('Mesenj — обмен сообщениями')  # заголовок
        self.resize(950, 750)
        self.data_dir = Path(data_dir or Path.home() / '.mesenj').expanduser().resolve()  # папка, где будут храниться настройки (по-умолчанию C:/Users/User/.mesenj)
        self.db = DBHandler(self.data_dir / 'users.sqlite3')  # идём в конструктор db/db_handler.py/DBHandler, всё взаимодействие с SQLite
        self.username = None
        self.sending = False
        self.image_data = b''
        self.rsa = None
        self.server = None
        self.closing = False
        self.signals = Signals(self)  # прицепляем сигналы к объекту окна
        self.signals.ready.connect(self._rsa_ready)  # соединяем сигналы с соответствующими функциями
        self.signals.received.connect(self._received)
        self.signals.error.connect(self._error)
        self.signals.sent.connect(self._sent)
        self.signals.send_failed.connect(self._send_failed)
        self._build_ui(port)  # настраиваем UI
        self._update_user()  # активируем анонимного юзера, пока не пройдёт авторизация в диалоге
        threading.Thread(target=self._load_keys, daemon=True).start()  # в отдельном потоке загружаем ключи (функция _load_keys)
        QTimer.singleShot(0, self.login)  # однократно вызвать диалог авторизации

    def _build_ui(self, port):  # настройка интерфейса для главного окна мессенджера
        root = QWidget()  # QMainWindow по-умолчанию ничего не имеет в себе. Необходимо создать виджет
        self.setCentralWidget(root)  # и установить его центральным в главном окне
        layout = QVBoxLayout(root)  # QVBox - вертикальный макет-контейнер расположения виджетов. В этот шаблон будут укладываться вообще всё. Назову его Джонни
        auth_row = QHBoxLayout()  # QHBox - горизонатльный. В этот кладутся имя пользователя, кнопка Войти и кнопка Выйти
        self.user_label = QLabel()
        auth_button = QPushButton('Войти / создать аккаунт')
        auth_button.clicked.connect(self.login)
        logout = QPushButton('Выйти')
        logout.clicked.connect(self.logout)
        auth_row.addWidget(self.user_label, 1)
        auth_row.addWidget(auth_button)
        auth_row.addWidget(logout)
        layout.addLayout(auth_row)  # добавляем данные юзера в макет Джонни

        settings = QGroupBox('Соединение')  # очерченная рамкой группа виджетов настроек
        form = QFormLayout(settings)  # макет формы ввода
        listener = QHBoxLayout()  # макет с прослушиваемым портом, кнопкой запуска прослушивания и надписью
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
        peer = QHBoxLayout()  # макет с адресом отправки, портом
        self.host = QLineEdit('127.0.0.1')
        self.host.setPlaceholderText('IP-адрес или имя компьютера')
        self.peer_port = QSpinBox()
        self.peer_port.setRange(1, 65535)
        self.peer_port.setValue(5001 if port == 5000 else 5000)
        peer.addWidget(self.host, 1)
        peer.addWidget(QLabel('Порт:'))
        peer.addWidget(self.peer_port)
        form.addRow('Получатель:', peer)
        self.algorithm = QComboBox()  # список доступных шифров (блочный/потоковый)
        self.algorithm.addItems(['AES-256-CBC', 'ChaCha20'])
        form.addRow('Шифр:', self.algorithm)
        layout.addWidget(settings)  # добавляем в Джонни настройки

        self.scroll = QScrollArea()  # область скроллинга
        self.scroll.setWidgetResizable(True)
        container = QWidget()  # виджет-подложка для области скроллинга
        self.messages = QVBoxLayout(container)  # макет, в котором будут располагаться сообщения
        self.messages.addStretch()
        self.scroll.setWidget(container)
        layout.addWidget(self.scroll, 1)  # добавляем область скроллинга в Джонни

        self.text = QPlainTextEdit()  # поле ввода текста
        self.text.setPlaceholderText('Текст сообщения…')
        self.text.setMaximumHeight(100)
        layout.addWidget(self.text)  # в Джонни
        image_row = QHBoxLayout()  # макет для управления изображением
        attach = QPushButton('Открыть изображение…')
        attach.clicked.connect(self.select_image)  # соединить кнопку выбора изображения с функцией выбора
        clear_image = QPushButton('Убрать изображение')
        clear_image.clicked.connect(self.clear_image)  # с функцией очистки изображения
        self.image_label = QLabel('Изображение не выбрано')
        self.send_button = QPushButton('Отправить')
        self.send_button.clicked.connect(self.send)  # соединить кнопку отправки сообщения с функцией
        image_row.addWidget(attach)
        image_row.addWidget(clear_image)
        image_row.addWidget(self.image_label, 1)
        image_row.addWidget(self.send_button)
        layout.addLayout(image_row)  # добавить макет с управлением изображением в Джонни
        self.statusBar().showMessage('Получение доступно без входа.')  # statusBar - строчка под нижней границей окна

    def _load_keys(self):
        try:
            # SQLite serialises first-time key creation across local instances.
            self.data_dir.mkdir(parents=True, exist_ok=True)  # создаём папку C:/Users/User/.messenj, если её ещё нет
            with sqlite3.connect(self.data_dir / 'keys-init.sqlite3', timeout=180) as lock:  # создать в ней файл keys-init (он как будто отдельная БД)
                lock.execute('BEGIN EXCLUSIVE')  # блокируем эту БД, чтобы никто её не изменил
                rsa = RSA(str(self.data_dir / 'keys'))  # создаём объект класса для взаимодействия с RSA (cypher/rsa.py)
            self.signals.ready.emit(rsa)  # посылаем сигнал об успешном создании объекта, выполняется _rsa_ready (131 строка)
        except Exception as exc:
            self.signals.error.emit(f'Не удалось подготовить RSA-ключи: {exc}')

    def _rsa_ready(self, rsa):
        if self.closing:
            return
        self.rsa = rsa  # сохраняем rsa-handler
        self.listen_button.setEnabled(True)  # делаем кнопку "Слушать порт" нажимаемой
        self.start_listener()  # начинаем слушать порт

    def start_listener(self):
        if not self.rsa:
            return
        port = self.listen_port.value()  # какой порт слушать
        if self.server and self.server.port == port:  # если мы уже слушаем этот порт, ничего не делать
            return
        try:
            server = MessageServer('0.0.0.0', port, self.rsa,
                                   self.signals.received.emit, self.signals.error.emit)  # создаём сервер, идём в конструктор network/transport.py/MessageServer
            server.start()
        except OSError as exc:
            QMessageBox.warning(self, 'Ошибка приёма', f'Не удалось открыть порт {port}: {exc}')
            return
        if self.server:  # если до этого уже слушали какой-то порт, останавливаем сервер, который слушал его
            self.server.stop()
        self.server = server
        self.listen_status.setText(f'Приём на порту {server.port}')  # изменяем надпись в соответствие с нвоым портом

    def login(self):
        dialog = LoginDialog(self, self.db)  # создать окошко авторизации, конструктор в gui/login_dialog.py
        if dialog.exec_() == QDialog.Accepted:  # если авторизация успешна
            self.username = dialog.username  # сохраняем имя юзера
            self._update_user()

    def logout(self):
        self.username = None  # очистить юзера
        self._update_user()

    def _update_user(self):
        self.user_label.setText(f'Пользователь: {self.username}' if self.username else 'Анонимный режим — только приём')
        self.send_button.setEnabled(bool(self.username) and not self.sending)  # делаем кнопку "Отправить" нажимаемой, если авторизован, иначе ненажимаемой

    def select_image(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Открыть изображение', '', 'Изображения (*.ppm *.jpg *.jpeg);;PPM (*.ppm);;JPEG (*.jpg *.jpeg)')  # открыть диалог выбора файла (только изображения .jpeg)
        if not path:
            return
        try:
            with open(path, 'rb') as f:
                data = f.read(MAX_IMAGE + 1)  # прочитать изображение
            if len(data) > MAX_IMAGE:
                raise ValueError('Максимальный размер изображения — 2 МиБ.')
            image = QImage.fromData(data)  # преобразовать в фото в QImage
            if image.isNull():
                raise ValueError('Не удалось открыть изображение.')
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, 'Ошибка изображения', str(exc))
            return
        self.image_data = data
        self.image_label.setText(Path(path).name)  # установить название фото в строчку
        self._show_image(image, 'Просмотр изображения')  # показать окошко с просмотром фото

    def clear_image(self):
        self.image_data = b''
        self.image_label.setText('Изображение не выбрано')

    def _show_image(self, image, title):
        dialog = QDialog(self)  # создать окошка с кнопками "ОК" и "Отмена"
        dialog.setWindowTitle(title)
        dialog.resize(800, 600)
        layout = QVBoxLayout(dialog)
        scroll = QScrollArea()  # область скроллинга
        label = QLabel()
        label.setPixmap(QPixmap.fromImage(image))  # установить изображение в виджет
        scroll.setWidget(label)
        layout.addWidget(scroll)
        dialog.exec_()  # показать окошко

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
        self._update_user()  # блокируем кнопку отправки (self.sending = True)
        self.statusBar().showMessage('Отправка…')
        def worker():
            try:
                send_message(host, port, username, text, image, algorithm)  # отправить сообщение через network/transport.py
                self.signals.sent.emit({'username': username, 'text': text, 'image': image})  # выпустить сигнал, выполнится функция _sent (231)
            except Exception as exc:
                self.signals.send_failed.emit(str(exc))  # 242 в случае неудачи
        threading.Thread(target=worker, daemon=True).start()

    def _sent(self, message):
        self.sending = False
        self._update_user()  # разблокировать кнопку отправки
        self._add_message(message, 'Отправлено')  # добавить сообщение в чат
        # Не стираем новые данные, введённые во время отправки.
        if self.text.toPlainText() == message['text']:  # очистить поле ввода от отправленного текста
            self.text.clear()
        if self.image_data == message['image']:  # очистить изображение, если его только что отправили
            self.clear_image()
        self.statusBar().showMessage('Сообщение доставлено.', 5000)

    def _send_failed(self, error):
        self.sending = False
        self._update_user()  # разблокировать кнопку отправки
        self.statusBar().showMessage('Ошибка отправки.', 5000)
        QMessageBox.warning(self, 'Ошибка отправки', error)

    def _received(self, message, address):
        self._add_message(message, f'Получено от {address[0]}')  # добавить сообщение в чат
        self.statusBar().showMessage('Получено новое сообщение.', 5000)

    def _add_message(self, message, direction):
        box = QGroupBox(f"{direction} · {message['username']}")  # макет, в котором будет всё новое сообщение с подписью "Отправлено"/"Пришло от ..."
        layout = QVBoxLayout(box)  # вертикальный макет с
        if message['text']:  # текстом
            label = QLabel(message['text'])
            label.setTextFormat(Qt.PlainText)
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.TextSelectableByMouse)
            layout.addWidget(label)
        if message['image']:  # изображением
            image = QImage.fromData(message['image'])
            if image.isNull():
                layout.addWidget(QLabel('Не удалось отобразить полученное изображение.'))
            else:
                thumb = QLabel()
                thumb.setPixmap(QPixmap.fromImage(image).scaled(320, 240, Qt.KeepAspectRatio, Qt.SmoothTransformation))  # ресайз изображения, чтобы влезло
                layout.addWidget(thumb)
                view = QPushButton('Открыть изображение')
                view.clicked.connect(lambda checked=False, img=image: self._show_image(img, 'Полученное изображение'))  # кнопка для открытия изображения в отдельном окне
                layout.addWidget(view)  # добавление всего, связанного с изображением, в макет
        self.messages.insertWidget(self.messages.count() - 1, box)  # вставить сообщение в макет перед полем ввода
        QTimer.singleShot(0, lambda: self.scroll.verticalScrollBar().setValue(self.scroll.verticalScrollBar().maximum()))  # прокрутить область скроллинга в самый низ

    def _error(self, message):  # не удалось создать RSA-ключи
        self.statusBar().showMessage(message, 15000)
        if not self.rsa:
            self.listen_status.setText('Ошибка подготовки ключа')
            QMessageBox.warning(self, 'Ошибка', message)

    def closeEvent(self, event):
        self.closing = True
        if self.server:
            self.server.stop()
        super().closeEvent(event)
