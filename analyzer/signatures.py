"""
File Signatures & Magic Bytes Detection Module
Identifies file types and signature characteristics based on binary data headers.
"""

import sys
import os

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

def detect_file_type(header_data):
    """
    Scans the header bytes of a block to identify its potential file type.
    Returns (File Type Description, Configuration Dict) or (None, None).
    """
    for name, info in config.FILE_SIGNATURES.items():
        if header_data.startswith(info["header"]):
            return name, info
    return None, None

def get_signature_confidence(signature_name, header_bytes):
    """
    Determines verification confidence.
    Longer, highly specific magic bytes have High confidence.
    Shorter ones (e.g. 2 bytes) have Medium or Low confidence due to collision risk.
    """
    if signature_name not in config.FILE_SIGNATURES:
        return "Low"
        
    header_len = len(config.FILE_SIGNATURES[signature_name]["header"])
    if header_len >= 4:
        return "High"
    elif header_len == 3:
        return "High"
    else:
        return "Medium"
