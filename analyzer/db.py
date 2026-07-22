"""
ForenDisk Database Manager
Handles SQLite schema initialization and database queries for ForenDisk cases.
"""

import sqlite3
import os
import sys
from datetime import datetime

# Add the parent folder to path to import config
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

def get_db_connection(db_path=config.CASES_DB):
    """Establishes connection to the SQLite database."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Creates the case database tables if they do not exist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Cases Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY,
        examiner TEXT NOT NULL,
        acquisition_date TEXT NOT NULL,
        notes TEXT,
        created_at TEXT NOT NULL
    )
    """)
    
    # 2. Evidence Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS evidence (
        evidence_id TEXT PRIMARY KEY,
        case_id TEXT,
        file_path TEXT NOT NULL,
        md5 TEXT,
        sha256 TEXT,
        original_sha256 TEXT,
        integrity_status TEXT,
        file_size INTEGER,
        detected_type TEXT,
        risk_score INTEGER,
        risk_level TEXT,
        FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
    )
    """)
    
    # 3. Chain of Custody Log Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS custody_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT,
        evidence_id TEXT,
        timestamp TEXT NOT NULL,
        user TEXT NOT NULL,
        action TEXT NOT NULL,
        remarks TEXT,
        FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
    )
    """)
    
    # 4. Carved Files Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS carved_files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT,
        offset INTEGER,
        hex_offset TEXT,
        type TEXT NOT NULL,
        category TEXT NOT NULL,
        recovered_path TEXT NOT NULL,
        confidence TEXT NOT NULL,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE
    )
    """)
    
    # 5. Extracted Strings Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS extracted_strings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT,
        category TEXT NOT NULL,
        value TEXT NOT NULL,
        context TEXT,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE
    )
    """)
    
    # 6. IOC Findings Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS ioc_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT,
        type TEXT NOT NULL,
        value TEXT NOT NULL,
        threat_indicator TEXT NOT NULL,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE
    )
    """)
    
    # 7. Browser Artifacts Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS browser_artifacts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT,
        browser TEXT NOT NULL,
        type TEXT NOT NULL,
        url TEXT,
        title TEXT,
        timestamp TEXT,
        extra_info TEXT,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE
    )
    """)
    
    # 8. Log Events Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS log_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT,
        timestamp TEXT,
        event_type TEXT NOT NULL,
        user TEXT,
        details TEXT,
        source_log TEXT,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE
    )
    """)
    
    # 9. Unified Timeline Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS timeline (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT,
        timestamp TEXT NOT NULL,
        source TEXT NOT NULL,
        artifact TEXT NOT NULL,
        action TEXT NOT NULL,
        description TEXT NOT NULL,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE
    )
    """)
    
    conn.commit()
    conn.close()

# Case Helper Functions
def add_case(case_id, examiner, notes=""):
    """Inserts a new forensic case."""
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    try:
        cursor.execute(
            "INSERT INTO cases (case_id, examiner, acquisition_date, notes, created_at) VALUES (?, ?, ?, ?, ?)",
            (case_id, examiner, now_str, notes, now_str)
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def get_case(case_id):
    """Retrieves case information."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_all_cases():
    """Retrieves list of all cases."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM cases ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Evidence Helper Functions
def add_evidence(evidence_id, case_id, file_path, md5=None, sha256=None, original_sha256=None, 
                 integrity_status="UNVERIFIED", file_size=0, detected_type="Unknown", risk_score=0, risk_level="LOW"):
    """Inserts or updates physical evidence attributes."""
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
        INSERT OR REPLACE INTO evidence 
        (evidence_id, case_id, file_path, md5, sha256, original_sha256, integrity_status, file_size, detected_type, risk_score, risk_level)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (evidence_id, case_id, file_path, md5, sha256, original_sha256, integrity_status, file_size, detected_type, risk_score, risk_level))
        conn.commit()
        return True
    except Exception as e:
        print(f"Error adding evidence: {e}")
        return False
    finally:
        conn.close()

def update_evidence_results(evidence_id, risk_score, risk_level):
    """Updates final analysis findings on evidence."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE evidence SET risk_score = ?, risk_level = ? WHERE evidence_id = ?", (risk_score, risk_level, evidence_id))
    conn.commit()
    conn.close()

def get_evidence(evidence_id):
    """Retrieves specific evidence details."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_evidence_for_case(case_id):
    """Retrieves all evidence associated with a case."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM evidence WHERE case_id = ?", (case_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Custody Helper Functions
def log_custody(case_id, evidence_id, user, action, remarks=""):
    """Appends an event to the Chain of Custody ledger."""
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    cursor.execute("""
    INSERT INTO custody_log (case_id, evidence_id, timestamp, user, action, remarks)
    VALUES (?, ?, ?, ?, ?, ?)
    """, (case_id, evidence_id, now_str, user, action, remarks))
    conn.commit()
    conn.close()

def get_custody_log(case_id, evidence_id=None):
    """Retrieves chain of custody records."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if evidence_id:
        cursor.execute("SELECT * FROM custody_log WHERE case_id = ? AND evidence_id = ? ORDER BY id ASC", (case_id, evidence_id))
    else:
        cursor.execute("SELECT * FROM custody_log WHERE case_id = ? ORDER BY id ASC", (case_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Carved helper
def add_carved_file(evidence_id, offset, hex_offset, file_type, category, recovered_path, confidence):
    """Inserts a carved file record."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO carved_files (evidence_id, offset, hex_offset, type, category, recovered_path, confidence)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (evidence_id, offset, hex_offset, file_type, category, recovered_path, confidence))
    conn.commit()
    conn.close()

def get_carved_files(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM carved_files WHERE evidence_id = ? ORDER BY offset ASC", (evidence_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Strings helper
def add_extracted_string(evidence_id, category, value, context=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO extracted_strings (evidence_id, category, value, context)
    VALUES (?, ?, ?, ?)
    """, (evidence_id, category, value, context))
    conn.commit()
    conn.close()

def get_extracted_strings(evidence_id, category=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    if category:
        cursor.execute("SELECT * FROM extracted_strings WHERE evidence_id = ? AND category = ? ORDER BY id ASC", (evidence_id, category))
    else:
        cursor.execute("SELECT * FROM extracted_strings WHERE evidence_id = ? ORDER BY id ASC", (evidence_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# IOC helper
def add_ioc_finding(evidence_id, ioc_type, value, threat_indicator):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO ioc_findings (evidence_id, type, value, threat_indicator)
    VALUES (?, ?, ?, ?)
    """, (evidence_id, ioc_type, value, threat_indicator))
    conn.commit()
    conn.close()

def get_ioc_findings(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM ioc_findings WHERE evidence_id = ? ORDER BY id ASC", (evidence_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Browser Helper
def add_browser_artifact(evidence_id, browser, type_, url, title, timestamp, extra_info=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO browser_artifacts (evidence_id, browser, type, url, title, timestamp, extra_info)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (evidence_id, browser, type_, url, title, timestamp, extra_info))
    conn.commit()
    conn.close()

def get_browser_artifacts(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM browser_artifacts WHERE evidence_id = ? ORDER BY timestamp ASC", (evidence_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Logs Helper
def add_log_event(evidence_id, timestamp, event_type, user, details, source_log):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO log_events (evidence_id, timestamp, event_type, user, details, source_log)
    VALUES (?, ?, ?, ?, ?, ?)
    """, (evidence_id, timestamp, event_type, user, details, source_log))
    conn.commit()
    conn.close()

def get_log_events(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM log_events WHERE evidence_id = ? ORDER BY timestamp ASC", (evidence_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Timeline Helper
def add_timeline_event(evidence_id, timestamp, source, artifact, action, description):
    conn = get_db_connection()
    cursor = conn.cursor()
    # Normalize timestamp (handle simple timestamps if needed)
    cursor.execute("""
    INSERT INTO timeline (evidence_id, timestamp, source, artifact, action, description)
    VALUES (?, ?, ?, ?, ?, ?)
    """, (evidence_id, timestamp, source, artifact, action, description))
    conn.commit()
    conn.close()

def get_timeline(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM timeline WHERE evidence_id = ? ORDER BY timestamp ASC", (evidence_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Initialize cases.db on load if executed directly
if __name__ == "__main__":
    init_db()
    print("[+] Database initialized successfully.")
