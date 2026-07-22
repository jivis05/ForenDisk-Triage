"""
File Metadata Extraction Module
Extracts OS-level file system metadata from target evidence files.
"""

import os
from datetime import datetime

def extract_file_metadata(filepath):
    """
    Extracts OS-level file attributes and return them as a dictionary.
    """
    if not os.path.exists(filepath):
        return {}
        
    try:
        stat = os.stat(filepath)
        return {
            'file_name': os.path.basename(filepath),
            'file_path': os.path.abspath(filepath),
            'file_size_bytes': stat.st_size,
            'file_size_mb': round(stat.st_size / (1024 * 1024), 2),
            'created': datetime.fromtimestamp(stat.st_ctime).strftime('%Y-%m-%d %H:%M:%S'),
            'modified': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            'accessed': datetime.fromtimestamp(stat.st_atime).strftime('%Y-%m-%d %H:%M:%S'),
        }
    except Exception as e:
        print(f"[!] Error extracting OS metadata: {e}")
        return {}
