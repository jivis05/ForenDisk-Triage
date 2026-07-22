"""
Cryptographic Hashing & Integrity Verification Module
Calculates hashes in a chunked manner and verifies integrity and status against known registries.
"""

import hashlib
import os
import sqlite3
import sys

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

def calculate_hashes(filepath):
    """Calculates MD5 and SHA256 hashes of a file by streaming it in chunks."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            while chunk := f.read(65536):
                md5.update(chunk)
                sha256.update(chunk)
        return md5.hexdigest(), sha256.hexdigest()
    except Exception as e:
        print(f"[!] Error calculating hashes for {filepath}: {e}")
        return None, None

def verify_integrity(calculated_sha256, original_sha256=None):
    """
    Compares the calculated hash against the pre-acquisition hash.
    Returns the integrity verification status.
    """
    if not original_sha256:
        return "UNVERIFIED"
    
    if calculated_sha256.strip().lower() == original_sha256.strip().lower():
        return "VERIFIED"
    else:
        return "INTEGRITY MISMATCH"

def init_known_hashes_db():
    """Initializes the database of known good and bad hashes."""
    conn = sqlite3.connect(config.KNOWN_HASHES_DB)
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS hash_registry (
        sha256 TEXT PRIMARY KEY,
        md5 TEXT,
        file_name TEXT,
        status TEXT NOT NULL, -- 'Good', 'Suspicious', 'Malware'
        description TEXT
    )
    """)
    conn.commit()
    conn.close()

def add_known_hash(sha256, md5=None, file_name=None, status="Good", description=""):
    """Registers a hash in the known hashes database."""
    init_known_hashes_db()
    conn = sqlite3.connect(config.KNOWN_HASHES_DB)
    cursor = conn.cursor()
    try:
        cursor.execute("""
        INSERT OR REPLACE INTO hash_registry (sha256, md5, file_name, status, description)
        VALUES (?, ?, ?, ?, ?)
        """, (sha256.lower(), md5.lower() if md5 else None, file_name, status, description))
        conn.commit()
        return True
    except Exception as e:
        print(f"[!] Error adding hash to registry: {e}")
        return False
    finally:
        conn.close()

def lookup_hash(sha256):
    """Looks up a SHA256 in the known hashes database."""
    init_known_hashes_db()
    conn = sqlite3.connect(config.KNOWN_HASHES_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM hash_registry WHERE sha256 = ?", (sha256.lower(),))
    row = cursor.fetchone()
    conn.close()
    if row:
        return {
            'sha256': row[0],
            'md5': row[1],
            'file_name': row[2],
            'status': row[3],
            'description': row[4]
        }
    return None
