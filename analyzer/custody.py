"""
Chain of Custody Tracking Module
Records and verifies history of custody changes and analytical steps on evidence files.
"""

import sys
import os
from datetime import datetime

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analyzer import db

def record_custody_event(case_id, evidence_id, examiner, action, remarks=""):
    """
    Records a new Chain of Custody entry.
    Also registers the event on the global timeline for the evidence.
    """
    # 1. Log to the custody ledger
    db.log_custody(case_id, evidence_id, examiner, action, remarks)
    
    # 2. Log to the unified timeline
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    db.add_timeline_event(
        evidence_id=evidence_id,
        timestamp=now_str,
        source="Chain of Custody",
        artifact=f"Evidence: {evidence_id}" if evidence_id else "Case Info",
        action=action,
        description=f"Action taken by {examiner}. Remarks: {remarks}" if remarks else f"Action taken by {examiner}."
    )
    print(f"[*] [Chain of Custody] {now_str} | User: {examiner} | Action: {action} | Remarks: {remarks}")

def get_custody_history(case_id, evidence_id=None):
    """Retrieves all custody entries for a case or evidence."""
    return db.get_custody_log(case_id, evidence_id)
