"""
Log File & EVTX Auditing Module
Parses Linux auth.log/syslogs and Windows EVTX/text logs for failed logins, administrator activity, services, and PowerShell.
"""

import re
import os
import sys
from datetime import datetime

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db
from analyzer import strings

def parse_log_file(filepath, evidence_id):
    """
    Accepts log files (.log, .txt, or EVTX binary) and scans for security events.
    Appends events to the database and unified timeline.
    """
    if not os.path.exists(filepath):
        print(f"[!] Log file not found: {filepath}")
        return []

    print(f"[*] Parsing log file: {filepath}")
    log_name = os.path.basename(filepath)
    events = []

    # Check if EVTX (Windows Event Log binary header)
    is_evtx = False
    try:
        with open(filepath, 'rb') as f:
            header = f.read(8)
            if header.startswith(b'ElfFile\x00'):
                is_evtx = True
    except Exception:
        pass

    lines = []
    if is_evtx:
        print("[*] EVTX binary detected. Carving event strings for auditing...")
        try:
            with open(filepath, 'rb') as f:
                binary_data = f.read()
            # Extract printable ASCII/Unicode strings from binary EVTX file
            lines = strings.extract_strings_from_binary(binary_data, min_length=10)
        except Exception as e:
            print(f"[!] Error carving strings from EVTX: {e}")
    else:
        # Standard text file parsing
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except Exception as e:
            print(f"[!] Error reading log file: {e}")

    # Regex definitions for parsing
    # 1. Linux Auth / Syslog patterns
    fail_login_re = re.compile(r'(?i)(?:failed password|authentication failure|logon failure|failed login|invalid user)\b')
    admin_login_re = re.compile(r'(?i)(?:accepted password|accepted publickey|session opened)\s+for\s+user\s+(?:root|administrator)\b')
    service_create_re = re.compile(r'(?i)(?:created service|installed service|systemd.*Started)\b')
    powershell_re = re.compile(r'(?i)(?:powershell\.exe|pwsh|bypass|-encodedcommand|-enc)\b')
    
    # 2. Windows Event ID markers (often present in EVTX string dumps or XML exports)
    win_fail_login_id = "4625"
    win_success_login_id = "4624"
    win_service_id = "7045"
    win_powershell_id = "4104"

    for idx, raw_line in enumerate(lines):
        line = raw_line.strip()
        if not line:
            continue
            
        event_type = None
        details = None
        user = "Unknown"
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')  # Fallback

        # Try to parse timestamp from line (common log format: Jan 15 12:05:00 or ISO 8601: 2026-07-21T12:05:00)
        ts_match = re.search(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\b', line)
        if ts_match:
            timestamp = ts_match.group(0).replace('T', ' ')
        else:
            # Check syslog month/day format
            syslog_ts_match = re.search(r'\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b', line)
            if syslog_ts_match:
                # Add year
                current_year = datetime.now().year
                timestamp = f"{current_year} {syslog_ts_match.group(0)}"

        # Evaluate events
        # Failed Logins
        if fail_login_re.search(line) or f"EventID={win_fail_login_id}" in line or f"EventID:{win_fail_login_id}" in line or (is_evtx and win_fail_login_id in line and "Logon" in line):
            event_type = "Login Fail"
            details = line[:250]
            # Try to extract user
            user_match = re.search(r'(?i)for\s+user\s+(\w+)|user[:=]\s*(\w+)|user\s+(\w+)\s+failed', line)
            if user_match:
                user = next(u for u in user_match.groups() if u is not None)
                
        # Administrator/SYSTEM Logins
        elif admin_login_re.search(line) or f"EventID={win_success_login_id}" in line or f"EventID:{win_success_login_id}" in line or (is_evtx and win_success_login_id in line and ("Administrator" in line or "SYSTEM" in line)):
            event_type = "Login Success"
            details = line[:250]
            user = "Administrator" if "admin" in line.lower() else "root"
            if "SYSTEM" in line:
                user = "SYSTEM"
                
        # Service Creations
        elif service_create_re.search(line) or f"EventID={win_service_id}" in line or f"EventID:{win_service_id}" in line or (is_evtx and win_service_id in line and "Service" in line):
            event_type = "Service Creation"
            details = line[:250]
            user = "SYSTEM"
            
        # PowerShell Activities
        elif powershell_re.search(line) or f"EventID={win_powershell_id}" in line or f"EventID:{win_powershell_id}" in line or (is_evtx and win_powershell_id in line):
            event_type = "PowerShell Activity"
            details = line[:250]
            user = "Administrator" if "admin" in line.lower() else "Unknown"

        if event_type:
            # Register event in database
            db.add_log_event(evidence_id, timestamp, event_type, user, details, log_name)
            
            # Register in unified timeline
            db.add_timeline_event(
                evidence_id=evidence_id,
                timestamp=timestamp,
                source="Log Auditor",
                artifact=log_name,
                action=event_type,
                description=f"User: {user} | Details: {details}"
            )
            
            events.append({
                'timestamp': timestamp,
                'type': event_type,
                'user': user,
                'details': details,
                'source': log_name
            })
            
    print(f"[+] Log audit completed. Extracted {len(events)} security events.")
    return events
