import argparse
import sys
from pathlib import Path

from PyQt5.QtWidgets import QApplication
from gui.main_window import MesMainWindow


def main():
    parser = argparse.ArgumentParser(description='Mesenj — локальный обмен сообщениями')  # создание парсера аргументов из командной строки
    parser.add_argument('--port', type=int, default=5000, help='локальный TCP-порт приёма (по умолчанию 5000)')
    parser.add_argument('--data-dir', type=Path, default=Path.home() / '.mesenj', help='каталог учётных записей и RSA-ключей')
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error('порт должен быть от 1 до 65535')
    app = QApplication(sys.argv[:1])
    window = MesMainWindow(data_dir=args.data_dir, port=args.port)  # создание главного окна, идём в конструктур gui/main_window.py
    window.show()
    return app.exec_()


if __name__ == '__main__':
    sys.exit(main())
