"""
Timeline Compilation Module
Aggregates metadata timestamps, custody changes, carved files, log events, and browser activities into a single chronological view.
"""

import os
import sys
from datetime import datetime

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db

def compile_evidence_timeline(evidence_id, image_path):
    """
    Parses file metadata timestamps and inserts them into the timeline table.
    Then, returns a sorted, deduplicated list of all forensic events.
    """
    if os.path.exists(image_path):
        try:
            stat = os.stat(image_path)
            # Create timestamp representations
            created_ts = datetime.fromtimestamp(stat.st_ctime).strftime('%Y-%m-%d %H:%M:%S')
            modified_ts = datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
            accessed_ts = datetime.fromtimestamp(stat.st_atime).strftime('%Y-%m-%d %H:%M:%S')
            
            filename = os.path.basename(image_path)
            
            # Insert file metadata events
            db.add_timeline_event(
                evidence_id=evidence_id,
                timestamp=created_ts,
                source="Metadata",
                artifact=filename,
                action="File Created",
                description=f"Evidence file was created on examiner's filesystem."
            )
            
            db.add_timeline_event(
                evidence_id=evidence_id,
                timestamp=modified_ts,
                source="Metadata",
                artifact=filename,
                action="File Modified",
                description=f"Evidence file was last modified."
            )
            
            db.add_timeline_event(
                evidence_id=evidence_id,
                timestamp=accessed_ts,
                source="Metadata",
                artifact=filename,
                action="File Accessed",
                description=f"Evidence file was last accessed."
            )
        except Exception as e:
            print(f"[!] Error parsing file stats for timeline: {e}")

    # Fetch all records sorted from DB
    events = db.get_timeline(evidence_id)
    
    # Sort in memory (database query is already sorted, but this serves as double verification)
    def parse_time(ts_str):
        try:
            return datetime.strptime(ts_str, '%Y-%m-%d %H:%M:%S')
        except ValueError:
            # Fallback for weird formats
            try:
                return datetime.strptime(ts_str, '%Y-%m-%d %H:%M:%S.%f')
            except ValueError:
                return datetime.min

    sorted_events = sorted(events, key=lambda x: parse_time(x['timestamp']))
    
    # Deduplicate identical actions at identical times
    seen = set()
    deduped = []
    for ev in sorted_events:
        key = (ev['timestamp'], ev['source'], ev['action'], ev['description'])
        if key not in seen:
            seen.add(key)
            deduped.append(ev)
            
    return deduped
