"""
ForenDisk Configuration Settings
Contains folders, file signatures, regex patterns, and risk weights.
"""

import os

# Base paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Data directories
EVIDENCE_DIR = os.path.join(BASE_DIR, "evidence")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
RECOVERED_DIR = os.path.join(BASE_DIR, "recovered")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
DATABASE_DIR = os.path.join(BASE_DIR, "database")

# Ensure all folders exist
for folder in [EVIDENCE_DIR, REPORTS_DIR, RECOVERED_DIR, LOGS_DIR, DATABASE_DIR]:
    os.makedirs(folder, exist_ok=True)

# Database locations
CASES_DB = os.path.join(DATABASE_DIR, "cases.db")
KNOWN_HASHES_DB = os.path.join(DATABASE_DIR, "known_hashes.db")

# Supported file signatures for carving
# Format: (Header, Trailer, Extension, Category, Default Size if no trailer found)
FILE_SIGNATURES = {
    "JPEG Image": {
        "header": b"\xFF\xD8\xFF",
        "trailer": b"\xFF\xD9",
        "extension": ".jpg",
        "category": "Images",
        "default_size": 256 * 1024 # 256 KB
    },
    "PNG Image": {
        "header": b"\x89PNG\r\n\x1a\n",
        "trailer": b"\x49\x45\x4e\x44\xae\x42\x60\x82",
        "extension": ".png",
        "category": "Images",
        "default_size": 512 * 1024 # 512 KB
    },
    "GIF Image": {
        "header": b"GIF8",
        "trailer": b"\x00\x3b",
        "extension": ".gif",
        "category": "Images",
        "default_size": 128 * 1024 # 128 KB
    },
    "BMP Image": {
        "header": b"BM",
        "trailer": None,
        "extension": ".bmp",
        "category": "Images",
        "default_size": 1024 * 1024 # 1 MB
    },
    "PDF Document": {
        "header": b"%PDF",
        "trailer": b"%%EOF",
        "extension": ".pdf",
        "category": "Documents",
        "default_size": 2 * 1024 * 1024 # 2 MB
    },
    "ZIP Archive": {
        "header": b"PK\x03\x04",
        "trailer": b"PK\x05\x06", # End of central directory record
        "extension": ".zip",
        "category": "Archives",
        "default_size": 5 * 1024 * 1024 # 5 MB
    },
    "RAR Archive": {
        "header": b"Rar!\x1a\x07",
        "trailer": None,
        "extension": ".rar",
        "category": "Archives",
        "default_size": 5 * 1024 * 1024 # 5 MB
    },
    "7Z Archive": {
        "header": b"7z\xbc\xaf\x27\x1c",
        "trailer": None,
        "extension": ".7z",
        "category": "Archives",
        "default_size": 10 * 1024 * 1024 # 10 MB
    },
    "MP3 Audio": {
        "header": b"ID3",
        "trailer": None,
        "extension": ".mp3",
        "category": "Audio/Video",
        "default_size": 4 * 1024 * 1024 # 4 MB
    },
    "MP4 Video": {
        "header": b"\x00\x00\x00\x20ftyp",
        "trailer": None,
        "extension": ".mp4",
        "category": "Audio/Video",
        "default_size": 15 * 1024 * 1024 # 15 MB
    },
    "SQLite Database": {
        "header": b"SQLite format 3\x00",
        "trailer": None,
        "extension": ".sqlite",
        "category": "Databases",
        "default_size": 1024 * 1024 # 1 MB
    },
    "Windows Executable": {
        "header": b"MZ",
        "trailer": None,
        "extension": ".exe",
        "category": "Executables",
        "default_size": 2 * 1024 * 1024 # 2 MB
    }
}

# Regex patterns for string and IOC extraction
PATTERNS = {
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b",
    "url": r"https?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+",
    "ip": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
    "windows_path": r"\b[A-Za-z]:\\(?:[A-Za-z0-9_.-]+\\)*[A-Za-z0-9_.-]+\b",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "credit_card": r"\b(?:\d[ -]*?){13,16}\b",
    "password_hint": r"(?i)\b(?:pass(?:word|wd)?|admin|secret|creds?|key)\s*[:=]\s*([A-Za-z0-9_@$#%&!+-]{4,30})\b"
}

# Risk Engine weights
RISK_WEIGHTS = {
    "private_key": 40,
    "credit_card": 40,
    "executable": 30,
    "password": 25,
    "ioc_powershell": 20,
    "archive": 10,
    "email": 5,
    "url": 5,
    "ip": 5
}
