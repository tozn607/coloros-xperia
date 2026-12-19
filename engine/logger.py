#!/usr/bin/env python3
"""Neva Engine Logger"""

class Logger:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

    @staticmethod
    def info(msg):
        print(f"{Logger.CYAN}[*]{Logger.ENDC} {msg}")

    @staticmethod
    def success(msg):
        print(f"{Logger.GREEN}[+]{Logger.ENDC} {msg}")

    @staticmethod
    def warn(msg):
        print(f"{Logger.WARNING}[!]{Logger.ENDC} {msg}")

    @staticmethod
    def warning(msg):
        print(f"{Logger.WARNING}[!]{Logger.ENDC} {msg}")

    @staticmethod
    def error(msg):
        print(f"{Logger.FAIL}[-]{Logger.ENDC} {msg}")

    @staticmethod
    def header(title):
        border = "=" * 62
        print(f"\n{Logger.HEADER}{Logger.BOLD}{border}\n {title}\n{border}{Logger.ENDC}")
