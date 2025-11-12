#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Crypto Scanner - Сканирование файлов на криптовалютные данные
Только реальные паттерны, без заглушек и имитаций
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import os
import re
import threading
import time
from datetime import datetime
from pathlib import Path
import json
import csv
import xml.etree.ElementTree as ET
from xml.dom import minidom

class CryptoScanner:
    def __init__(self, root):
        self.root = root
        self.root.title("Crypto Scanner - Анализ криптовалютных данных")
        self.root.geometry("1400x900")
        self.root.resizable(True, True)
        
        self.is_scanning = False
        self.scan_thread = None
        self.selected_path = ""
        self.scan_mode = "file"
        
        self.stats = {
            'loaded': 0,
            'verified': 0,
            'remaining': 0,
            'invalid': 0,
            'found': 0,
            'private_key': 0,
            'public_key': 0,
            'private_key_short': 0,
            'mnemonic': 0,
            'address': 0
        }
        
        # Фильтр строгости
        self.strictness_level = tk.StringVar(value="medium")
        
        # Папка для результатов - прямо на рабочий стол
        self.desktop_path = os.path.join(os.path.expanduser("~"), "Desktop")
        self.results_folder = self.desktop_path
        
        self.results = []
        self.log_messages = []
        
        self.patterns = self._load_patterns()
        self.suspicious_phrases = self._load_suspicious_phrases()
        
        self.create_gui()
        
    def _load_patterns(self):
        """Загрузка паттернов валидации из существующего кода"""
        return {
            'bitcoin': {
                'address': {
                    'legacy': r'^1[1-9A-HJ-NP-Za-km-z]{25,34}$',
                    'segwit': r'^3[1-9A-HJ-NP-Za-km-z]{25,34}$', 
                    'bech32': r'^bc1[ac-hj-np-z02-9]{8,87}$',
                    'taproot': r'^bc1p[ac-hj-np-z02-9]{8,87}$'
                },
                'private_key': {
                    'wif': r'^[5][1-9A-HJ-NP-Za-km-z]{50}$',
                    'wif_compressed': r'^[KL][1-9A-HJ-NP-Za-km-z]{51}$',
                    'hex': r'^[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'compressed': r'^02[0-9a-fA-F]{64}$',
                    'uncompressed': r'^04[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'ethereum': {
                'address': {
                    'standard': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'bsc': {
                'address': {
                    'standard': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'polygon': {
                'address': {
                    'standard': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'fantom': {
                'address': {
                    'standard': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'avalanche': {
                'address': {
                    'c_chain': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'moonriver': {
                'address': {
                    'standard': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'moonbeam': {
                'address': {
                    'standard': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            },
            'cronos': {
                'address': {
                    'standard': r'^0x[0-9a-fA-F]{40}$'
                },
                'private_key': {
                    'hex': r'^[0-9a-fA-F]{64}$',
                    'with_0x': r'^0x[0-9a-fA-F]{64}$'
                },
                'private_key_short': {
                    'hex_32': r'^[0-9a-fA-F]{32}$',
                    'hex_40': r'^[0-9a-fA-F]{40}$',
                    'hex_48': r'^[0-9a-fA-F]{48}$',
                    'hex_56': r'^[0-9a-fA-F]{56}$'
                },
                'public_key': {
                    'uncompressed': r'^[0-9a-fA-F]{128}$',
                    'with_0x': r'^0x[0-9a-fA-F]{128}$'
                },
                'mnemonic': {
                    'bip39_12': r'^([a-z]+ ){11}[a-z]+$',
                    'bip39_15': r'^([a-z]+ ){14}[a-z]+$',
                    'bip39_18': r'^([a-z]+ ){17}[a-z]+$',
                    'bip39_21': r'^([a-z]+ ){20}[a-z]+$',
                    'bip39_24': r'^([a-z]+ ){23}[a-z]+$'
                }
            }
        }
    
    def _load_suspicious_phrases(self):
        """Загрузка библиотеки подозрительных фраз для мнемоник"""
        return {
            # Common crypto-related phrases that might indicate real mnemonics
            'crypto_related': [
                'bitcoin', 'ethereum', 'wallet', 'private', 'seed', 'mnemonic', 
                'recovery', 'phrase', 'backup', 'secret', 'key', 'address',
                'blockchain', 'crypto', 'currency', 'digital', 'token', 'coin',
                'metamask', 'trust', 'ledger', 'trezor', 'exchange', 'binance',
                'coinbase', 'kraken', 'trading', 'mining', 'staking', 'defi'
            ],
            # Action words that might indicate wallet operations
            'action_words': [
                'import', 'export', 'restore', 'recover', 'backup', 'save',
                'generate', 'create', 'access', 'login', 'sign', 'verify',
                'transfer', 'send', 'receive', 'withdraw', 'deposit', 'trade'
            ],
            # Security-related words
            'security_words': [
                'password', 'passphrase', 'security', 'protect', 'secure',
                'encrypt', 'decrypt', 'authenticate', 'authorize', 'verify'
            ],
            # BIP39 word list fragments (partial)
            'bip39_fragments': [
                'abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb',
                'abstract', 'absurd', 'abuse', 'access', 'accident', 'account',
                'accuse', 'achieve', 'acid', 'acoustic', 'acquire', 'across', 'act',
                'action', 'actor', 'actress', 'actual', 'adapt', 'add', 'addict',
                'address', 'adjust', 'admit', 'adult', 'advance', 'advice', 'aerobic',
                'affair', 'afford', 'afraid', 'again', 'age', 'agent', 'agree',
                'ahead', 'aim', 'air', 'airport', 'aisle', 'alarm', 'album',
                'alcohol', 'alert', 'alien', 'all', 'alley', 'allow', 'almost',
                'alone', 'alpha', 'already', 'also', 'alter', 'always', 'amateur',
                'amazing', 'among', 'amount', 'amused', 'analyst', 'anchor',
                'ancient', 'anger', 'angle', 'angry', 'animal', 'ankle', 'announce'
            ]
        }
    
    def create_gui(self):
        """Создание графического интерфейса"""
        
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        main_frame.rowconfigure(7, weight=1)
        
        ttk.Label(main_frame, text="Выбор источника:", font=('Arial', 11, 'bold')).grid(row=0, column=0, sticky=tk.W, pady=5)
        
        source_frame = ttk.Frame(main_frame)
        source_frame.grid(row=0, column=1, sticky=(tk.W, tk.E), pady=5)
        
        ttk.Button(source_frame, text="Выбрать файл", command=self.select_file).pack(side=tk.LEFT, padx=5)
        ttk.Button(source_frame, text="Выбрать папку", command=self.select_folder).pack(side=tk.LEFT, padx=5)
        
        self.path_label = ttk.Label(source_frame, text="Не выбрано", foreground="gray")
        self.path_label.pack(side=tk.LEFT, padx=10)
        
        ttk.Label(main_frame, text="Тип данных:", font=('Arial', 11, 'bold')).grid(row=1, column=0, sticky=tk.W, pady=5)
        
        data_type_frame = ttk.Frame(main_frame)
        data_type_frame.grid(row=1, column=1, sticky=(tk.W, tk.E), pady=5)
        
        self.data_types = {
            'private_key': tk.BooleanVar(value=True),
            'private_key_short': tk.BooleanVar(value=False),
            'public_key': tk.BooleanVar(value=False),
            'mnemonic': tk.BooleanVar(value=False),
            'address': tk.BooleanVar(value=False)
        }
        
        ttk.Checkbutton(data_type_frame, text="Private Key", variable=self.data_types['private_key']).pack(side=tk.LEFT, padx=10)
        ttk.Checkbutton(data_type_frame, text="Private Key Short", variable=self.data_types['private_key_short']).pack(side=tk.LEFT, padx=10)
        ttk.Checkbutton(data_type_frame, text="Public Key", variable=self.data_types['public_key']).pack(side=tk.LEFT, padx=10)
        ttk.Checkbutton(data_type_frame, text="Mnemonic", variable=self.data_types['mnemonic']).pack(side=tk.LEFT, padx=10)
        ttk.Checkbutton(data_type_frame, text="Address", variable=self.data_types['address']).pack(side=tk.LEFT, padx=10)
        
        # Фильтр строгости
        ttk.Label(main_frame, text="Строгость:", font=('Arial', 11, 'bold')).grid(row=2, column=0, sticky=tk.W, pady=5)
        
        strictness_frame = ttk.Frame(main_frame)
        strictness_frame.grid(row=2, column=1, sticky=(tk.W, tk.E), pady=5)
        
        ttk.Radiobutton(strictness_frame, text="Легкая (все подозрительные)", 
                       variable=self.strictness_level, value="easy").pack(side=tk.LEFT, padx=10)
        ttk.Radiobutton(strictness_frame, text="Средняя (сбалансированная)", 
                       variable=self.strictness_level, value="medium").pack(side=tk.LEFT, padx=10)
        ttk.Radiobutton(strictness_frame, text="Строгая (только валидные)", 
                       variable=self.strictness_level, value="strict").pack(side=tk.LEFT, padx=10)
        
        ttk.Label(main_frame, text="Валюты:", font=('Arial', 11, 'bold')).grid(row=3, column=0, sticky=tk.W, pady=5)
        
        currency_frame = ttk.Frame(main_frame)
        currency_frame.grid(row=3, column=1, sticky=(tk.W, tk.E), pady=5)
        
        self.currencies = {
            'bitcoin': tk.BooleanVar(value=True),
            'ethereum': tk.BooleanVar(value=True),
            'bsc': tk.BooleanVar(value=False),
            'polygon': tk.BooleanVar(value=False),
            'fantom': tk.BooleanVar(value=False),
            'avalanche': tk.BooleanVar(value=False),
            'moonriver': tk.BooleanVar(value=False),
            'moonbeam': tk.BooleanVar(value=False),
            'cronos': tk.BooleanVar(value=False)
        }
        
        row_count = 0
        col_count = 0
        for currency, var in self.currencies.items():
            ttk.Checkbutton(currency_frame, text=currency.upper(), variable=var).grid(row=row_count, column=col_count, sticky=tk.W, padx=10, pady=2)
            col_count += 1
            if col_count > 2:
                col_count = 0
                row_count += 1
        
        ttk.Label(main_frame, text="Управление:", font=('Arial', 11, 'bold')).grid(row=4, column=0, sticky=tk.W, pady=5)
        
        control_frame = ttk.Frame(main_frame)
        control_frame.grid(row=4, column=1, sticky=(tk.W, tk.E), pady=5)
        
        self.start_button = ttk.Button(control_frame, text="Старт", command=self.start_scan, style='Success.TButton')
        self.start_button.pack(side=tk.LEFT, padx=5)
        
        self.stop_button = ttk.Button(control_frame, text="Стоп", command=self.stop_scan, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(control_frame, text="Удалить дубликаты", command=self.delete_duplicates, style='Warning.TButton').pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Сохранить результаты", command=self.save_results).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Сохранить логи", command=self.save_logs).pack(side=tk.LEFT, padx=5)
        
        # Progress Bar
        ttk.Label(main_frame, text="Прогресс:", font=('Arial', 11, 'bold')).grid(row=5, column=0, sticky=tk.W, pady=5)
        
        progress_frame = ttk.Frame(main_frame)
        progress_frame.grid(row=5, column=1, sticky=(tk.W, tk.E), pady=5)
        
        self.progress_bar = ttk.Progressbar(progress_frame, length=800, mode='determinate')
        self.progress_bar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        self.progress_label = ttk.Label(progress_frame, text="0%", font=('Arial', 10, 'bold'))
        self.progress_label.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(main_frame, text="Статистика:", font=('Arial', 11, 'bold')).grid(row=6, column=0, sticky=tk.W, pady=5)
        
        stats_frame = ttk.LabelFrame(main_frame, text="Статистика сканирования", padding="10")
        stats_frame.grid(row=6, column=1, sticky=(tk.W, tk.E), pady=5)
        
        stats_grid = ttk.Frame(stats_frame)
        stats_grid.pack(fill=tk.BOTH, expand=True)
        
        self.stats_labels = {}
        stat_items = [
            ('loaded', 'Загружено аккаунтов:', 0, 0),
            ('verified', 'Проверено аккаунтов:', 0, 1),
            ('remaining', 'Осталось:', 0, 2),
            ('invalid', 'Невалидных:', 1, 0),
            ('found', 'Всего найдено:', 1, 1),
            ('private_key', 'Private Key:', 2, 0),
            ('public_key', 'Public Key:', 2, 1),
            ('private_key_short', 'Private Key Short:', 2, 2),
            ('mnemonic', 'Mnemonic:', 3, 0),
            ('address', 'Address:', 3, 1)
        ]
        
        for key, label_text, row, col in stat_items:
            ttk.Label(stats_grid, text=label_text, font=('Arial', 9, 'bold')).grid(row=row, column=col*2, sticky=tk.W, padx=10, pady=2)
            self.stats_labels[key] = ttk.Label(stats_grid, text="0", font=('Arial', 9), foreground="blue")
            self.stats_labels[key].grid(row=row, column=col*2+1, sticky=tk.W, padx=10, pady=2)
        
        ttk.Label(main_frame, text="Терминал:", font=('Arial', 11, 'bold')).grid(row=7, column=0, sticky=(tk.W, tk.N), pady=5)
        
        terminal_frame = ttk.LabelFrame(main_frame, text="Логи сканирования", padding="5")
        terminal_frame.grid(row=7, column=1, sticky=(tk.W, tk.E, tk.N, tk.S), pady=5)
        terminal_frame.rowconfigure(0, weight=1)
        terminal_frame.columnconfigure(0, weight=1)
        
        self.terminal = scrolledtext.ScrolledText(terminal_frame, height=15, width=100, font=('Courier', 9), 
                                                   bg='#1e1e1e', fg='#00ff00', insertbackground='white')
        self.terminal.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        self.terminal.config(state=tk.DISABLED)
        
        # Показываем путь к папке результатов
        self.log(f"Результаты будут сохранены на рабочий стол: {self.results_folder}", 'SUCCESS')
        
    def log(self, message, level='INFO'):
        """Вывод сообщения в терминал"""
        timestamp = datetime.now().strftime('%H:%M:%S')
        log_entry = f"[{timestamp}] [{level}] {message}"
        self.log_messages.append(log_entry)
        
        self.terminal.config(state=tk.NORMAL)
        
        if level == 'ERROR':
            self.terminal.insert(tk.END, log_entry + '\n', 'error')
            self.terminal.tag_config('error', foreground='#ff0000')
        elif level == 'SUCCESS':
            self.terminal.insert(tk.END, log_entry + '\n', 'success')
            self.terminal.tag_config('success', foreground='#00ff00')
        elif level == 'FOUND':
            self.terminal.insert(tk.END, log_entry + '\n', 'found')
            self.terminal.tag_config('found', foreground='#ffff00')
        else:
            self.terminal.insert(tk.END, log_entry + '\n')
        
        self.terminal.see(tk.END)
        self.terminal.config(state=tk.DISABLED)
        
    def update_stats(self):
        """Обновление статистики на экране"""
        for key, label in self.stats_labels.items():
            label.config(text=str(self.stats[key]))
        
        # Обновляем progress bar
        if self.stats['loaded'] > 0:
            progress = (self.stats['verified'] / self.stats['loaded']) * 100
            self.progress_bar['value'] = progress
            self.progress_label.config(text=f"{progress:.1f}%")
        else:
            self.progress_bar['value'] = 0
            self.progress_label.config(text="0%")
    
    def select_file(self):
        """Выбор файла"""
        filepath = filedialog.askopenfilename(title="Выберите файл для сканирования")
        if filepath:
            self.selected_path = filepath
            self.scan_mode = "file"
            self.path_label.config(text=os.path.basename(filepath), foreground="black")
            self.log(f"Выбран файл: {filepath}")
            
    def select_folder(self):
        """Выбор папки"""
        folderpath = filedialog.askdirectory(title="Выберите папку для сканирования")
        if folderpath:
            self.selected_path = folderpath
            self.scan_mode = "folder"
            self.path_label.config(text=os.path.basename(folderpath), foreground="black")
            self.log(f"Выбрана папка: {folderpath}")
    
    def validate_data(self, data, currency, data_type):
        """Валидация данных по паттерну с учетом строгости"""
        if currency not in self.patterns:
            return False, None
            
        if data_type not in self.patterns[currency]:
            return False, None
            
        patterns = self.patterns[currency][data_type]
        strictness = self.strictness_level.get()
        
        for format_name, pattern in patterns.items():
            matched = re.match(pattern, data.strip())
            
            if matched:
                # Строгая проверка - дополнительные валидации
                if strictness == "strict":
                    if data_type == 'private_key' and len(data.strip()) < 52:
                        continue
                    if data_type == 'address' and len(data.strip()) < 26:
                        continue
                    if data_type == 'mnemonic':
                        words = data.strip().split()
                        if len(words) not in [12, 15, 18, 21, 24]:
                            continue
                
                # Легкая проверка - принимаем почти все
                elif strictness == "easy":
                    return True, format_name
                
                # Средняя проверка - стандартная валидация
                return True, format_name
                
        return False, None
    
    def is_suspicious_phrase(self, phrase):
        """Проверка, содержит ли фраза подозрительные слова из библиотеки"""
        words = phrase.lower().split()
        
        # Check if any word is in suspicious phrases libraries
        for category, word_list in self.suspicious_phrases.items():
            for word in words:
                for suspicious_word in word_list:
                    if word == suspicious_word or word.startswith(suspicious_word):
                        return True
        
        return False
    
    def is_conversation_context(self, text):
        """Проверка, является ли текст частью переписки/диалога"""
        text_lower = text.lower()
        
        # Conversation indicators
        conversation_patterns = [
            r'\b(hi|hello|hey|привет|здравствуй)\b',
            r'\b(how are you|how are you doing|как дела|как ты)\b',
            r'\b(thank you|thanks|спасибо|благодарю)\b',
            r'\b(yes|no|yeah|да|нет|ага)\b',
            r'\b(please|can you|could you|пожалуйста|можешь|можете)\b',
            r'\b(sorry|excuse me|извини|извините)\b',
            r'\b(ok|okay|good|fine|хорошо|окей|нормально)\b',
            r'\b(what|when|where|why|how|что|когда|где|почему|как)\b',
            r'\b(i think|i believe|я думаю|я считаю)\b',
            r'\b(do you know|did you know|ты знаешь|вы знаете)\b',
            r'\b(let me tell you|скажу тебе|скажу вам)\b',
            r'\b(by the way|кстати)\b',
            r'\b(really|seriously|действительно|серьезно)\b',
            r'\b(of course|конечно)\b'
        ]
        
        for pattern in conversation_patterns:
            if re.search(pattern, text_lower):
                return True
        
        # Check for conversational structure
        if re.search(r'[.!?]\s*[a-zа-я]', text):  # Multiple sentences
            return True
            
        # Check for questions
        if '?' in text or 'чтобы' in text or 'чтоб' in text:
            return True
            
        return False
    
    def scan_text(self, text, filename=""):
        """Сканирование текста на наличие криптоданных"""
        lines = text.split('\n')
        
        selected_currencies = [c for c, v in self.currencies.items() if v.get()]
        selected_types = [t for t, v in self.data_types.items() if v.get()]
        
        if not selected_currencies or not selected_types:
            return
        
        for line_num, line in enumerate(lines, 1):
            if not self.is_scanning:
                break
                
            self.stats['verified'] += 1
            self.stats['remaining'] = self.stats['loaded'] - self.stats['verified']
            self.update_stats()
            
            line_lower = line.lower()
            
            # Check if this line is part of a conversation
            is_conversation = self.is_conversation_context(line)
            
            if 'mnemonic' in selected_types:
                words = line_lower.split()
                for currency in selected_currencies:
                    found_positions = set()
                    for window_size in [24, 21, 18, 15, 12]:
                        if len(words) >= window_size:
                            for i in range(len(words) - window_size + 1):
                                if i in found_positions:
                                    continue
                                    
                                phrase = ' '.join(words[i:i+window_size])
                                is_valid, format_type = self.validate_data(phrase, currency, 'mnemonic')
                                
                                # Find mnemonics in conversation context or with suspicious phrases
                                if is_valid and (self.is_suspicious_phrase(phrase) or is_conversation):
                                    context_type = "conversation" if is_conversation else "suspicious phrase"
                                    result = {
                                        'file': filename,
                                        'line': line_num,
                                        'type': 'mnemonic',
                                        'currency': currency,
                                        'format': format_type,
                                        'value': phrase,
                                        'context': context_type
                                    }
                                    self.results.append(result)
                                    self.stats['found'] += 1
                                    self.stats['mnemonic'] += 1
                                    self.update_stats()
                                    self.log(f"НАЙДЕНО: {currency.upper()} mnemonic ({format_type}) в {filename}:{line_num} [{context_type}]", 'FOUND')
                                    
                                    for pos in range(i, i + window_size):
                                        found_positions.add(pos)
            
            non_mnemonic_types = [t for t in selected_types if t != 'mnemonic']
            
            if non_mnemonic_types:
                for word in line.split():
                    word = word.strip()
                    if len(word) < 8:
                        continue
                    
                    found_match = False
                        
                    for currency in selected_currencies:
                        for data_type in non_mnemonic_types:
                            is_valid, format_type = self.validate_data(word, currency, data_type)
                            
                            if is_valid:
                                # Add file path as location info for private keys
                                location_info = f"Сохранено в: {filename}"
                                if data_type == 'private_key' or data_type == 'private_key_short':
                                    location_info += f" (Локация: {os.path.abspath(filename)})"
                                
                                result = {
                                    'file': filename,
                                    'line': line_num,
                                    'type': data_type,
                                    'currency': currency,
                                    'format': format_type,
                                    'value': word,
                                    'location': location_info
                                }
                                self.results.append(result)
                                self.stats['found'] += 1
                                self.stats[data_type] += 1
                                found_match = True
                                self.update_stats()
                                
                                # Special logging for private keys with location
                                if data_type == 'private_key' or data_type == 'private_key_short':
                                    self.log(f"НАЙДЕНО PRIVATE KEY: {currency.upper()} {data_type} ({format_type}) в {filename}:{line_num} - {location_info}", 'FOUND')
                                else:
                                    self.log(f"НАЙДЕНО: {currency.upper()} {data_type} ({format_type}) в {filename}:{line_num}", 'FOUND')
                    
                    if not found_match and len(word) >= 8:
                        self.stats['invalid'] += 1
                        self.update_stats()
                            
    def scan_file(self, filepath):
        """Сканирование отдельного файла"""
        try:
            self.log(f"Сканирование файла: {filepath}")
            
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Подсчитываем количество строк (аккаунтов)
            lines = content.split('\n')
            num_lines = len([line for line in lines if line.strip()])
            self.stats['loaded'] += num_lines
            self.stats['remaining'] = self.stats['loaded'] - self.stats['verified']
            self.update_stats()
            
            self.scan_text(content, os.path.basename(filepath))
            
        except Exception as e:
            self.log(f"Ошибка при чтении файла {filepath}: {str(e)}", 'ERROR')
    
    def scan_worker(self):
        """Рабочий поток сканирования"""
        try:
            self.log("Начало сканирования...", 'SUCCESS')
            self.stats = {
                'loaded': 0, 'verified': 0, 'remaining': 0, 'invalid': 0, 'found': 0,
                'private_key': 0, 'public_key': 0, 'private_key_short': 0,
                'mnemonic': 0, 'address': 0
            }
            self.results = []
            self.update_stats()
            
            if self.scan_mode == "file":
                self.scan_file(self.selected_path)
            else:
                for root, dirs, files in os.walk(self.selected_path):
                    for file in files:
                        if not self.is_scanning:
                            break
                        filepath = os.path.join(root, file)
                        self.scan_file(filepath)
            
            if self.is_scanning:
                self.log(f"Сканирование завершено! Найдено: {self.stats['found']}", 'SUCCESS')
            else:
                self.log("Сканирование остановлено пользователем", 'INFO')
                
        except Exception as e:
            self.log(f"Критическая ошибка: {str(e)}", 'ERROR')
        finally:
            self.is_scanning = False
            self.start_button.config(state=tk.NORMAL)
            self.stop_button.config(state=tk.DISABLED)
    
    def start_scan(self):
        """Запуск сканирования"""
        if not self.selected_path:
            messagebox.showwarning("Предупреждение", "Выберите файл или папку для сканирования")
            return
        
        if not any(v.get() for v in self.data_types.values()):
            messagebox.showwarning("Предупреждение", "Выберите хотя бы один тип данных")
            return
            
        if not any(v.get() for v in self.currencies.values()):
            messagebox.showwarning("Предупреждение", "Выберите хотя бы одну валюту")
            return
        
        self.is_scanning = True
        self.start_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        
        self.scan_thread = threading.Thread(target=self.scan_worker, daemon=True)
        self.scan_thread.start()
        
    def stop_scan(self):
        """Остановка сканирования"""
        self.is_scanning = False
        self.log("Запрос на остановку сканирования...", 'INFO')
    
    def delete_duplicates(self):
        """Удаление дубликатов из результатов"""
        if not self.results:
            messagebox.showinfo("Информация", "Нет результатов для обработки")
            return
        
        original_count = len(self.results)
        
        # Create unique entries based on value, type, and currency
        unique_results = []
        seen_values = set()
        
        for result in self.results:
            # Create a unique key for duplicate detection
            key = (result['value'].lower().strip(), result['type'], result['currency'])
            
            if key not in seen_values:
                seen_values.add(key)
                unique_results.append(result)
        
        self.results = unique_results
        duplicates_removed = original_count - len(self.results)
        
        self.stats['found'] = len(self.results)
        self.update_stats()
        
        if duplicates_removed > 0:
            self.log(f"Удалено {duplicates_removed} дубликатов. Осталось {len(self.results)} уникальных результатов.", 'SUCCESS')
            messagebox.showinfo("Успех", f"Удалено {duplicates_removed} дубликатов. Осталось {len(self.results)} уникальных результатов.")
        else:
            self.log("Дубликаты не найдены.", 'INFO')
            messagebox.showinfo("Информация", "Дубликаты не найдены.")
    
    def save_results(self):
        """Сохранение результатов"""
        if not self.results:
            messagebox.showinfo("Информация", "Нет результатов для сохранения")
            return
        
        filter_window = tk.Toplevel(self.root)
        filter_window.title("Выбор данных для экспорта")
        filter_window.geometry("500x400")
        filter_window.transient(self.root)
        filter_window.grab_set()
        
        ttk.Label(filter_window, text="Выберите типы данных для экспорта:", font=('Arial', 11, 'bold')).pack(pady=10)
        
        export_types = {}
        for data_type in ['private_key', 'private_key_short', 'public_key', 'mnemonic', 'address']:
            var = tk.BooleanVar(value=True)
            export_types[data_type] = var
            ttk.Checkbutton(filter_window, text=data_type.replace('_', ' ').title(), variable=var).pack(anchor=tk.W, padx=20, pady=5)
        
        ttk.Label(filter_window, text="Выберите формат сохранения:", font=('Arial', 11, 'bold')).pack(pady=10)
        
        format_var = tk.StringVar(value="txt")
        ttk.Radiobutton(filter_window, text="TXT (Текстовый файл)", variable=format_var, value="txt").pack(anchor=tk.W, padx=20, pady=3)
        ttk.Radiobutton(filter_window, text="JSON (JSON формат)", variable=format_var, value="json").pack(anchor=tk.W, padx=20, pady=3)
        ttk.Radiobutton(filter_window, text="CSV (Excel CSV)", variable=format_var, value="csv").pack(anchor=tk.W, padx=20, pady=3)
        ttk.Radiobutton(filter_window, text="XML (XML формат)", variable=format_var, value="xml").pack(anchor=tk.W, padx=20, pady=3)
        
        def do_export():
            selected_types = [t for t, v in export_types.items() if v.get()]
            
            if not selected_types:
                messagebox.showwarning("Предупреждение", "Выберите хотя бы один тип данных")
                return
            
            filter_window.destroy()
            
            filtered_results = [r for r in self.results if r['type'] in selected_types]
            
            if not filtered_results:
                messagebox.showinfo("Информация", "Нет результатов выбранных типов")
                return
            
            # Генерируем имя файла с таймстампом
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            selected_format = format_var.get()
            default_filename = f"crypto_results_{timestamp}.{selected_format}"
            # Сохраняем ПРЯМО на рабочий стол
            default_path = os.path.join(self.desktop_path, default_filename)
            
            try:
                if selected_format == "txt":
                    self._save_as_txt(filtered_results, default_path)
                elif selected_format == "json":
                    self._save_as_json(filtered_results, default_path)
                elif selected_format == "csv":
                    self._save_as_csv(filtered_results, default_path)
                elif selected_format == "xml":
                    self._save_as_xml(filtered_results, default_path)
                
                self.log(f"Результаты сохранены ({len(filtered_results)} записей): {default_path}", 'SUCCESS')
                messagebox.showinfo("Успех", f"Сохранено {len(filtered_results)} записей \n\n{default_path}")
                
            except Exception as e:
                self.log(f"Ошибка при сохранении результатов: {str(e)}", 'ERROR')
                messagebox.showerror("Ошибка", f"Не удалось сохранить результаты: {str(e)}")
        
        ttk.Button(filter_window, text="Экспортировать", command=do_export).pack(pady=20)
        ttk.Button(filter_window, text="Отмена", command=filter_window.destroy).pack()
    
    def _save_as_txt(self, results, filepath):
        """Сохранение в TXT формате"""
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write(f"CRYPTO SCANNER RESULTS - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*80 + "\n\n")
            
            for idx, result in enumerate(results, 1):
                f.write(f"[{idx}] {result['currency'].upper()} {result['type'].upper()} ({result['format']})\n")
                f.write(f"Value: {result['value']}\n")
                f.write(f"File: {result['file']}, Line: {result['line']}\n")
                
                if result['type'] == 'mnemonic' and 'context' in result:
                    f.write(f"Context: {result['context']}\n")
                
                if (result['type'] == 'private_key' or result['type'] == 'private_key_short') and 'location' in result:
                    f.write(f"{result['location']}\n")
                
                f.write("-"*80 + "\n")
    
    def _save_as_json(self, results, filepath):
        """Сохранение в JSON формате"""
        enhanced_results = []
        for result in results:
            enhanced_result = result.copy()
            if enhanced_result['type'] in ['private_key', 'private_key_short']:
                if 'location' not in enhanced_result:
                    enhanced_result['location'] = f"Сохранено в: {result['file']} (Локация: {os.path.abspath(result['file'])})"
            enhanced_results.append(enhanced_result)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump({
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'total_results': len(enhanced_results),
                'results': enhanced_results
            }, f, ensure_ascii=False, indent=2)
    
    def _save_as_csv(self, results, filepath):
        """Сохранение в CSV формате"""
        with open(filepath, 'w', newline='', encoding='utf-8-sig') as f:
            fieldnames = ['Currency', 'Type', 'Format', 'Value', 'File', 'Line', 'Context', 'Location']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            
            writer.writeheader()
            for result in results:
                writer.writerow({
                    'Currency': result['currency'].upper(),
                    'Type': result['type'],
                    'Format': result['format'],
                    'Value': result['value'],
                    'File': result['file'],
                    'Line': result['line'],
                    'Context': result.get('context', ''),
                    'Location': result.get('location', '')
                })
    
    def _save_as_xml(self, results, filepath):
        """Сохранение в XML формате"""
        root = ET.Element('CryptoScanResults')
        root.set('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        root.set('total', str(len(results)))
        
        for result in results:
            item = ET.SubElement(root, 'Result')
            ET.SubElement(item, 'Currency').text = result['currency'].upper()
            ET.SubElement(item, 'Type').text = result['type']
            ET.SubElement(item, 'Format').text = result['format']
            ET.SubElement(item, 'Value').text = result['value']
            ET.SubElement(item, 'File').text = result['file']
            ET.SubElement(item, 'Line').text = str(result['line'])
            
            if 'context' in result:
                ET.SubElement(item, 'Context').text = result['context']
            if 'location' in result:
                ET.SubElement(item, 'Location').text = result['location']
        
        # Красивое форматирование
        xml_str = minidom.parseString(ET.tostring(root)).toprettyxml(indent="  ")
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(xml_str)
    
    def save_logs(self):
        """Сохранение логов"""
        if not self.log_messages:
            messagebox.showinfo("Информация", "Нет логов для сохранения")
            return
        
        filepath = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt"), ("All files", "*.*")]
        )
        
        if not filepath:
            return
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                for log_entry in self.log_messages:
                    f.write(log_entry + '\n')
            
            self.log(f"Логи сохранены: {filepath}", 'SUCCESS')
            messagebox.showinfo("Успех", f"Логи сохранены в {filepath}")
            
        except Exception as e:
            self.log(f"Ошибка при сохранении логов: {str(e)}", 'ERROR')
            messagebox.showerror("Ошибка", f"Не удалось сохранить логи: {str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = CryptoScanner(root)
    
    style = ttk.Style()
    style.configure('Success.TButton', foreground='green')
    style.configure('Warning.TButton', foreground='orange')
    
    root.mainloop()