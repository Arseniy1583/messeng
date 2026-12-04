from PyQt5.QtWidgets import QDialog, QLineEdit, QPushButton, QVBoxLayout, QHBoxLayout, QLabel, QMessageBox


class LoginDialog(QDialog):
    def __init__(self, parent=None, db_handler=None):
        super().__init__(parent)
        self.setWindowTitle('Вход в Mesenj')
        self.db = db_handler
        self.username = None
        self.textName = QLineEdit()
        self.textName.setPlaceholderText('Имя пользователя')
        self.textName.setMaxLength(64)
        self.textPass = QLineEdit()
        self.textPass.setPlaceholderText('Пароль')
        self.textPass.setEchoMode(QLineEdit.Password)  # вместо пароля будут звёздочки
        self.textPass.returnPressed.connect(self.handleLogin)  # нажатие на Enter вызовет handleLogin
        login = QPushButton('Войти')
        register = QPushButton('Создать аккаунт')
        anonymous = QPushButton('Продолжить без входа')
        login.clicked.connect(self.handleLogin)  # кнопка Войти связывается с handleLogin
        register.clicked.connect(self.handleRegister)  # кнопка регистрации связывается с handleRegister
        anonymous.clicked.connect(self.accept)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('Войдите, чтобы отправлять сообщения. Приём доступен всем.'))
        layout.addWidget(self.textName)
        layout.addWidget(self.textPass)
        buttons = QHBoxLayout()
        buttons.addWidget(login)
        buttons.addWidget(register)
        layout.addLayout(buttons)
        layout.addWidget(anonymous)

    def handleLogin(self):
        username = self.textName.text().strip()
        if self.db.check_user(username, self.textPass.text()):  # если такой юзер существует и пароль совпал
            self.username = username
            self.accept()  # закрыть диалог авторизации с флагом "Успешно"
        else:
            QMessageBox.warning(self, 'Ошибка входа', 'Неверное имя пользователя или пароль.')

    def handleRegister(self):
        try:
            self.username = self.db.register_user(self.textName.text(), self.textPass.text())  # зарегать юзера, сразу установить его как текущего пользователя
        except ValueError as exc:
            QMessageBox.warning(self, 'Ошибка регистрации', str(exc))
            return
        self.accept()  # закрыть диалог авторизации с флагом "Успешно"
