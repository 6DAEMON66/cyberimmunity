import logging
from logging import StreamHandler, FileHandler, Formatter
import sys
import platform


class CustomFormatter(Formatter):
    grey = '\033[37m'
    green = '\033[32m'
    yellow = '\033[33m'
    red = '\033[31m'
    bold_red = '\033[31m\033[1m'
    reset = '\033[0m'

    FORMATS = {
        logging.DEBUG: f'[%(asctime)s]:[{grey}%(levelname)s{reset}]:[{yellow}%(name)s{reset}]:%(message)s',
        logging.INFO: f'[%(asctime)s]:[{green}%(levelname)s{reset}]:[{yellow}%(name)s{reset}]:%(message)s',
        logging.WARNING: f'[%(asctime)s]:[{yellow}%(levelname)s{reset}]:[{yellow}%(name)s{reset}]:%(message)s',
        logging.ERROR: f'[%(asctime)s]:[{red}%(levelname)s{reset}]:[{yellow}%(name)s{reset}]:%(message)s',
        logging.CRITICAL: f'[%(asctime)s]:[{bold_red}%(levelname)s{reset}]:[{yellow}%(name)s{reset}]:%(message)s',
    }

    def format(self, record):
        if platform.system() == 'Windows':
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        log_fmt = self.FORMATS.get(record.levelno)
        formatter = logging.Formatter(log_fmt, datefmt='%H:%M:%S')
        return formatter.format(record)


def get_sokol_logger(name: str = 'SokolJournal', file_path: str = './action_log.txt') -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)

    stream_handler = StreamHandler(stream=sys.stdout)
    stream_handler.setFormatter(CustomFormatter())
    logger.addHandler(stream_handler)

    file_handler = FileHandler(file_path, mode='w', encoding='utf-8')
    file_handler.setFormatter(Formatter(fmt='[%(asctime)s]:%(levelname)s:%(name)s:%(message)s'))
    logger.addHandler(file_handler)

    return logger
