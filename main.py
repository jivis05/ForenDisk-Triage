"""
ForenDisk CLI Core Entrypoint
Provides commands to manage cases, import evidence, execute analyses, and generate reports.
"""

import argparse
import os
import sys
from datetime import datetime
import config

# Import submodules
from analyzer import db
from analyzer import hashing
from analyzer import custody
from analyzer import metadata
from analyzer import signatures
from analyzer import carving
from analyzer import strings
from analyzer import ioc
from analyzer import risk
from analyzer import timeline
from analyzer import browser
from analyzer import log_parser
from analyzer import report

def cmd_create_case(args):
    """Creates a new case and logs the action."""
    db.init_db()
    success = db.add_case(args.case_id, args.examiner, args.notes)
    if success:
        custody.record_custody_event(
            case_id=args.case_id,
            evidence_id=None,
            examiner=args.examiner,
            action="Case Created",
            remarks=f"Forensic case initialized. Examiner: {args.examiner}. Notes: {args.notes}"
        )
        print(f"[OK] Case '{args.case_id}' successfully created.")
    else:
        print(f"[!] Error: Case ID '{args.case_id}' already exists.")

def cmd_add_evidence(args):
    """Registers an evidence image, calculates hashes, and runs integrity checks."""
    db.init_db()
    case = db.get_case(args.case_id)
    if not case:
        print(f"[!] Case '{args.case_id}' not found. Please create it first.")
        return False
        
    if not os.path.exists(args.image):
        print(f"[!] Evidence file not found: {args.image}")
        return False
        
    print(f"[*] Registering evidence file: {args.image}")
    
    # Calculate hashes
    md5, sha256 = hashing.calculate_hashes(args.image)
    if not md5:
        print("[!] Error: Could not calculate cryptographic hashes of evidence file.")
        return False
        
    # Check integrity
    integrity = hashing.verify_integrity(sha256, args.original_hash)
    
    # Check against known registries
    hashing.init_known_hashes_db()
    threat_info = hashing.lookup_hash(sha256)
    threat_status = threat_info['status'] if threat_info else "Unknown"
    
    # Get metadata
    stat = os.stat(args.image)
    file_size = stat.st_size
    
    # Detect basic type from file header
    with open(args.image, 'rb') as f:
        header = f.read(16)
    type_name, _ = signatures.detect_file_type(header)
    detected_type = type_name if type_name else "Unknown Disk Image / Binary Blob"
    
    # Save to database
    success = db.add_evidence(
        evidence_id=args.evidence_id,
        case_id=args.case_id,
        file_path=os.path.abspath(args.image),
        md5=md5,
        sha256=sha256,
        original_sha256=args.original_hash,
        integrity_status=integrity,
        file_size=file_size,
        detected_type=detected_type
    )
    
    if success:
        remarks = f"File size: {file_size} bytes. Status: {integrity}. Threat Profile: {threat_status}"
        custody.record_custody_event(
            case_id=args.case_id,
            evidence_id=args.evidence_id,
            examiner=case['examiner'],
            action="Evidence Registered",
            remarks=remarks
        )
        print(f"[OK] Evidence '{args.evidence_id}' registered and verified.")
        return True
    return False

def cmd_analyze(args):
    """Executes the full triage and forensic analysis workflow."""
    db.init_db()
    
    # 1. Automatic Case / Evidence Registration if missing
    case = db.get_case(args.case_id)
    if not case:
        print(f"[*] Case '{args.case_id}' not found. Creating automatic case record...")
        db.add_case(args.case_id, args.examiner, "Auto-created during analysis run.")
        case = db.get_case(args.case_id)
        custody.record_custody_event(args.case_id, None, args.examiner, "Case Created", "Automatic Case Creation")
        
    evidence = db.get_evidence(args.evidence_id)
    if not evidence:
        print(f"[*] Evidence '{args.evidence_id}' not registered. Registering...")
        # Create argparse structure to call add_evidence
        add_args = argparse.Namespace(
            case_id=args.case_id,
            evidence_id=args.evidence_id,
            image=args.image,
            original_hash=args.original_hash
        )
        registered = cmd_add_evidence(add_args)
        if not registered:
            return
        evidence = db.get_evidence(args.evidence_id)

    image_path = evidence['file_path']
    examiner = case['examiner']
    
    print("\n" + "="*65)
    print(f"        FORENDISK ANALYZER TRIAGE - CASE: {args.case_id}")
    print("="*65 + "\n")
    
    # 2. File Integrity Recap
    print(f"[+] Cryptographic Integrity Status: {evidence['integrity_status']}")
    print(f"    Calculated SHA-256: {evidence['sha256']}")
    print(f"    Calculated MD5:     {evidence['md5']}")
    
    # 3. File Carving
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "File Carving Started", "Carving signatures sector-by-sector")
    carved_list = carving.carve_disk_image(image_path, args.case_id, args.evidence_id, examiner)
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "File Carving Completed", f"Recovered {len(carved_list)} items")

    # 4. String Extraction & Classification
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "String Analysis Started", "Extracting ASCII/Unicode strings")
    strings.classify_and_store_strings(image_path, args.evidence_id)
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "String Analysis Completed")

    # 5. IOC Threat Intelligence Scanning
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Threat IOC Scan Started", "Cross referencing with threat intelligence patterns")
    ioc.scan_for_iocs(args.evidence_id)
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Threat IOC Scan Completed")

    # 6. Browser Artifacts Parsing
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Browser Audit Started", "Parsing history databases")
    # Scan carved files for browser databases
    carved_dir = os.path.join(config.RECOVERED_DIR, args.case_id)
    browser.scan_carved_for_browser_data(carved_dir, args.evidence_id)
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Browser Audit Completed")

    # 7. Log Auditing
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Log File Audit Started")
    # Scan carved directory for log/txt files
    parsed_log_events = 0
    if os.path.exists(carved_dir):
        for root, _, files in os.walk(carved_dir):
            for file in files:
                if file.endswith('.log') or file.endswith('.txt') or file.endswith('.evtx'):
                    full_path = os.path.join(root, file)
                    events = log_parser.parse_log_file(full_path, args.evidence_id)
                    parsed_log_events += len(events)
                    
    # Also scan evidence directory for general logs to capture mock logs
    mock_log = os.path.join(config.EVIDENCE_DIR, "security_logs.log")
    if os.path.exists(mock_log):
        events = log_parser.parse_log_file(mock_log, args.evidence_id)
        parsed_log_events += len(events)
        
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Log File Audit Completed", f"Audited log events: {parsed_log_events}")

    # 8. Timeline Compilation
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Timeline Generation Started")
    timeline.compile_evidence_timeline(args.evidence_id, image_path)
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Timeline Generation Completed")

    # 9. Risk Scoring Calculations
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Risk Calculation Started")
    risk_results = risk.calculate_evidence_risk(args.evidence_id)
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Risk Calculation Completed", f"Score: {risk_results['score']}/100. Severity: {risk_results['level']}")

    # 10. Multi-Format Report Compiling
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Reports Export Started")
    report_paths = report.generate_reports(args.case_id, args.evidence_id)
    custody.record_custody_event(args.case_id, args.evidence_id, examiner, "Reports Export Completed", f"Reports: HTML, PDF, JSON")
    
    print("\n" + "="*65)
    print(f"        TRIAGE COMPLETED SUCCESSFULLY - CASE: {args.case_id}")
    print(f"        RISK RATING: {risk_results['score']}/100 [{risk_results['level']}]")
    print(f"        HTML Report: {report_paths['html']}")
    if report_paths['pdf']:
        print(f"        PDF Report:  {report_paths['pdf']}")
    print("="*65 + "\n")

def cmd_add_hash(args):
    """Inserts a single hash into the known database registry."""
    hashing.init_known_hashes_db()
    success = hashing.add_known_hash(
        sha256=args.sha256,
        md5=args.md5,
        file_name=args.name,
        status=args.status,
        description=args.desc
    )
    if success:
        print(f"[OK] Registered hash for '{args.name}' successfully.")
    else:
        print("[!] Error adding hash.")

def cmd_list_cases(args):
    """Displays cases in the SQLite database."""
    db.init_db()
    cases = db.get_all_cases()
    if not cases:
        print("[*] No forensic cases found in cases.db.")
        return
        
    print("\n" + "-"*65)
    print(f"{'Case ID':<15} | {'Examiner':<15} | {'Created At':<20} | Notes")
    print("-"*65)
    for c in cases:
        print(f"{c['case_id']:<15} | {c['examiner']:<15} | {c['created_at']:<20} | {c['notes']}")
    print("-"*65 + "\n")

def main():
    parser = argparse.ArgumentParser(
        description="ForenDisk - Automated Forensic Triage and Disk Image Analysis Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", help="Available sub-commands")

    # Command: create-case
    p_case = subparsers.add_parser("create-case", help="Initializes a new forensic case log")
    p_case.add_argument("--case-id", required=True, help="Unique Case Identifier (e.g. CASE-001)")
    p_case.add_argument("--examiner", required=True, help="Name of forensic investigator")
    p_case.add_argument("--notes", default="", help="General investigation description notes")

    # Command: add-evidence
    p_ev = subparsers.add_parser("add-evidence", help="Registers evidence file and verifies integrity")
    p_ev.add_argument("--case-id", required=True, help="Case Identifier")
    p_ev.add_argument("--evidence-id", required=True, help="Evidence Identifier (e.g. HDD-01)")
    p_ev.add_argument("--image", required=True, help="Path to evidence disk image file (.dd, .img, .raw)")
    p_ev.add_argument("--original-hash", default=None, help="Original SHA-256 hash calculated at acquisition")

    # Command: analyze
    p_an = subparsers.add_parser("analyze", help="Launches sector carving, IOC matching, and generates reports")
    p_an.add_argument("--case-id", required=True, help="Case Identifier")
    p_an.add_argument("--evidence-id", required=True, help="Evidence Identifier")
    p_an.add_argument("--image", required=True, help="Path to evidence disk image file")
    p_an.add_argument("--original-hash", default=None, help="Original SHA-256 hash for integrity comparison")
    p_an.add_argument("--examiner", default="Analyst", help="Forensic investigator name (if auto-registering case)")

    # Command: add-hash
    p_hash = subparsers.add_parser("add-hash", help="Inserts target signature to threat intelligence DB")
    p_hash.add_argument("--sha256", required=True, help="SHA-256 hash value")
    p_hash.add_argument("--md5", default=None, help="MD5 hash value")
    p_hash.add_argument("--name", required=True, help="Associated file name")
    p_hash.add_argument("--status", choices=["Good", "Suspicious", "Malware"], required=True, help="Threat status categorization")
    p_hash.add_argument("--desc", default="", help="Remarks on registry entry")

    # Command: list-cases
    subparsers.add_parser("list-cases", help="Lists details of all registered cases")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    try:
        if args.command == "create-case":
            cmd_create_case(args)
        elif args.command == "add-evidence":
            cmd_add_evidence(args)
        elif args.command == "analyze":
            cmd_analyze(args)
        elif args.command == "add-hash":
            cmd_add_hash(args)
        elif args.command == "list-cases":
            cmd_list_cases(args)
    except KeyboardInterrupt:
        print("\n[!] Execution cancelled by user.")
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
