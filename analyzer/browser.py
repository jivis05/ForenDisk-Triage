"""
Browser Artifact Parser Module
Parses Chrome and Firefox SQLite history, bookmarks, cookies, and downloads databases.
"""

import sqlite3
import os
import sys
from datetime import datetime, timedelta, timezone

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db

def chrome_time_to_str(chrome_time):
    """Converts Chrome microsecond timestamp (since Jan 1 1601) to readable string."""
    try:
        if not chrome_time:
            return "Unknown"
        # Chrome epoch starts 1601-01-01. Python epoch starts 1970-01-01.
        # Difference is 11644473600 seconds.
        seconds = chrome_time / 1000000.0 - 11644473600
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return "Unknown"

def firefox_time_to_str(firefox_time):
    """Converts Firefox epoch microseconds timestamp to readable string."""
    try:
        if not firefox_time:
            return "Unknown"
        return datetime.fromtimestamp(firefox_time / 1000000.0, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return "Unknown"

def parse_chrome_history(db_path, evidence_id):
    """Parses Google Chrome History SQLite DB."""
    if not os.path.exists(db_path):
        return []
        
    print(f"[*] Parsing Chrome History: {db_path}")
    artifacts = []
    
    conn = None
    try:
        # Create a temp copy of the database to bypass locking issues
        import shutil
        temp_path = db_path + "_temp"
        shutil.copyfile(db_path, temp_path)
        
        conn = sqlite3.connect(temp_path)
        cursor = conn.cursor()
        
        # 1. Parse Visited URL History
        try:
            cursor.execute("""
            SELECT urls.url, urls.title, visits.visit_time, urls.visit_count 
            FROM urls 
            JOIN visits ON urls.id = visits.url 
            ORDER BY visits.visit_time DESC LIMIT 200
            """)
            for url, title, visit_time, visit_count in cursor.fetchall():
                time_str = chrome_time_to_str(visit_time)
                db.add_browser_artifact(evidence_id, "Chrome", "History", url, title, time_str, f"Visits: {visit_count}")
                db.add_timeline_event(
                    evidence_id=evidence_id,
                    timestamp=time_str,
                    source="Browser",
                    artifact="Chrome History",
                    action="Visited Page",
                    description=f"Visited URL: {url} | Title: {title}"
                )
                artifacts.append({"browser": "Chrome", "type": "History", "url": url, "title": title, "time": time_str})
        except sqlite3.Error as e:
            print(f"[-] Chrome URL table parse failed: {e}")

        # 2. Parse Downloads History
        try:
            cursor.execute("""
            SELECT target_path, start_time, received_bytes, referrer 
            FROM downloads 
            ORDER BY start_time DESC LIMIT 50
            """)
            for target_path, start_time, received_bytes, referrer in cursor.fetchall():
                time_str = chrome_time_to_str(start_time)
                size_mb = round(received_bytes / (1024 * 1024), 2)
                extra = f"File Size: {size_mb} MB | Referrer: {referrer}"
                db.add_browser_artifact(evidence_id, "Chrome", "Download", referrer, target_path, time_str, extra)
                db.add_timeline_event(
                    evidence_id=evidence_id,
                    timestamp=time_str,
                    source="Browser",
                    artifact="Chrome Download",
                    action="Downloaded File",
                    description=f"Downloaded: {target_path} | Size: {size_mb} MB"
                )
                artifacts.append({"browser": "Chrome", "type": "Download", "url": referrer, "title": target_path, "time": time_str})
        except sqlite3.Error as e:
            pass
            
        conn.close()
        os.remove(temp_path)
    except Exception as e:
        print(f"[!] Error parsing Chrome DB: {e}")
        if conn:
            conn.close()
            
    return artifacts

def parse_firefox_history(db_path, evidence_id):
    """Parses Mozilla Firefox places.sqlite DB."""
    if not os.path.exists(db_path):
        return []
        
    print(f"[*] Parsing Firefox History: {db_path}")
    artifacts = []
    
    conn = None
    try:
        import shutil
        temp_path = db_path + "_temp"
        shutil.copyfile(db_path, temp_path)
        
        conn = sqlite3.connect(temp_path)
        cursor = conn.cursor()
        
        # 1. Parse Visited URL History
        try:
            cursor.execute("""
            SELECT moz_places.url, moz_places.title, moz_historyvisits.visit_date, moz_places.visit_count 
            FROM moz_places 
            JOIN moz_historyvisits ON moz_places.id = moz_historyvisits.place_id 
            ORDER BY moz_historyvisits.visit_date DESC LIMIT 200
            """)
            for url, title, visit_date, visit_count in cursor.fetchall():
                time_str = firefox_time_to_str(visit_date)
                db.add_browser_artifact(evidence_id, "Firefox", "History", url, title, time_str, f"Visits: {visit_count}")
                db.add_timeline_event(
                    evidence_id=evidence_id,
                    timestamp=time_str,
                    source="Browser",
                    artifact="Firefox History",
                    action="Visited Page",
                    description=f"Visited URL: {url} | Title: {title}"
                )
                artifacts.append({"browser": "Firefox", "type": "History", "url": url, "title": title, "time": time_str})
        except sqlite3.Error as e:
            print(f"[-] Firefox URL table parse failed: {e}")
            
        conn.close()
        os.remove(temp_path)
    except Exception as e:
        print(f"[!] Error parsing Firefox DB: {e}")
        if conn:
            conn.close()
            
    return artifacts

def scan_carved_for_browser_data(recovered_case_dir, evidence_id):
    """
    Scans the carved files directory for SQLite databases that might contain
    browser history structures, then automatically parses them.
    """
    if not os.path.exists(recovered_case_dir):
        return []
        
    parsed_items = []
    
    for root, dirs, files in os.walk(recovered_case_dir):
        for f in files:
            # We look for sqlite files
            if f.endswith('.sqlite') or 'history' in f.lower():
                full_path = os.path.join(root, f)
                
                # Check table structures
                try:
                    conn = sqlite3.connect(full_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
                    tables = [row[0] for row in cursor.fetchall()]
                    conn.close()
                    
                    if 'urls' in tables and 'visits' in tables:
                        parsed_items.extend(parse_chrome_history(full_path, evidence_id))
                    elif 'moz_places' in tables and 'moz_historyvisits' in tables:
                        parsed_items.extend(parse_firefox_history(full_path, evidence_id))
                except Exception:
                    continue
                    
    return parsed_items
