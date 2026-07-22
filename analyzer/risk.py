"""
Risk Assessment Engine
Aggregates findings, applies weighted categories, and normalizes risk scores into a 0-100 index.
"""

import sys
import os

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db

def calculate_evidence_risk(evidence_id):
    """
    Retrieves carved files, strings, and IOC findings from DB, 
    calculates a weighted risk sum, and normalizes it to a 0-100 scale.
    """
    total_score = 0
    findings_list = []
    
    # 1. Fetch from Database
    carved = db.get_carved_files(evidence_id)
    strings_found = db.get_extracted_strings(evidence_id)
    iocs = db.get_ioc_findings(evidence_id)
    
    # 2. Count findings and apply weighted caps
    # Private Keys
    pkeys = [s for s in strings_found if s['category'] == 'Private Key']
    if pkeys:
        score = min(len(pkeys) * config.RISK_WEIGHTS['private_key'], 80)
        total_score += score
        findings_list.append({"Finding": f"Private Keys Found ({len(pkeys)})", "Weight": config.RISK_WEIGHTS['private_key'], "Subtotal": score})

    # Credit Cards
    ccs = [s for s in strings_found if s['category'] == 'Credit Card']
    if ccs:
        score = min(len(ccs) * config.RISK_WEIGHTS['credit_card'], 80)
        total_score += score
        findings_list.append({"Finding": f"Credit Card Numbers Found ({len(ccs)})", "Weight": config.RISK_WEIGHTS['credit_card'], "Subtotal": score})

    # Executables carved
    exes = [c for c in carved if c['category'] == 'Executables']
    if exes:
        score = min(len(exes) * config.RISK_WEIGHTS['executable'], 60)
        total_score += score
        findings_list.append({"Finding": f"Executable Files Inside Image ({len(exes)})", "Weight": config.RISK_WEIGHTS['executable'], "Subtotal": score})

    # Password Hints
    pwds = [s for s in strings_found if s['category'] == 'Password Hint']
    if pwds:
        score = min(len(pwds) * config.RISK_WEIGHTS['password'], 50)
        total_score += score
        findings_list.append({"Finding": f"Password References Detected ({len(pwds)})", "Weight": config.RISK_WEIGHTS['password'], "Subtotal": score})

    # PowerShell Commands & Base64 IOCs
    ps_iocs = [i for i in iocs if i['type'] in ('PowerShell Command', 'Base64 Blob')]
    if ps_iocs:
        score = min(len(ps_iocs) * config.RISK_WEIGHTS['ioc_powershell'], 40)
        total_score += score
        findings_list.append({"Finding": f"Encoded PowerShell/Base64 Blobs ({len(ps_iocs)})", "Weight": config.RISK_WEIGHTS['ioc_powershell'], "Subtotal": score})

    # Archives carved
    arcs = [c for c in carved if c['category'] == 'Archives']
    if arcs:
        score = min(len(arcs) * config.RISK_WEIGHTS['archive'], 20)
        total_score += score
        findings_list.append({"Finding": f"Compressed Archives Carved ({len(arcs)})", "Weight": config.RISK_WEIGHTS['archive'], "Subtotal": score})

    # Emails
    emails = [s for s in strings_found if s['category'] == 'Email']
    if emails:
        score = min(len(emails) * config.RISK_WEIGHTS['email'], 15)
        total_score += score
        findings_list.append({"Finding": f"Email Addresses Extracted ({len(emails)})", "Weight": config.RISK_WEIGHTS['email'], "Subtotal": score})

    # URLs
    urls = [s for s in strings_found if s['category'] == 'URL']
    if urls:
        score = min(len(urls) * config.RISK_WEIGHTS['url'], 15)
        total_score += score
        findings_list.append({"Finding": f"Web URLs Found ({len(urls)})", "Weight": config.RISK_WEIGHTS['url'], "Subtotal": score})

    # IP Addresses (Suspicious)
    ips = [i for i in iocs if i['type'] == 'IP Address']
    if ips:
        score = min(len(ips) * config.RISK_WEIGHTS['ip'], 15)
        total_score += score
        findings_list.append({"Finding": f"Suspicious IP Addresses ({len(ips)})", "Weight": config.RISK_WEIGHTS['ip'], "Subtotal": score})

    # Known Threat Hash Match
    evidence_meta = db.get_evidence(evidence_id)
    if evidence_meta and evidence_meta['sha256']:
        # Check against hash database (e.g. if the image itself is malicious, or nested file hashes)
        # We can look up the image hash
        from analyzer import hashing
        threat_match = hashing.lookup_hash(evidence_meta['sha256'])
        if threat_match and threat_match['status'] == 'Malware':
            total_score += 90
            findings_list.append({"Finding": "Evidence File SHA-256 Matches Known Malware Registry", "Weight": 90, "Subtotal": 90})
        elif threat_match and threat_match['status'] == 'Suspicious':
            total_score += 45
            findings_list.append({"Finding": "Evidence File SHA-256 Matches Known Suspicious Registry", "Weight": 45, "Subtotal": 45})

    # 3. Normalize score to 0 - 100 range
    # Normalizing baseline: Let's assume a sum of 120 points represents the threshold of CRITICAL (100/100) risk
    max_baseline = 120.0
    normalized_score = min(int((total_score / max_baseline) * 100), 100)

    # 4. Map to Severity Levels
    if normalized_score >= 75:
        risk_level = "CRITICAL"
    elif normalized_score >= 50:
        risk_level = "HIGH"
    elif normalized_score >= 25:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Save to database
    db.update_evidence_results(evidence_id, normalized_score, risk_level)
    
    return {
        "score": normalized_score,
        "level": risk_level,
        "findings": findings_list,
        "raw_sum": total_score
    }
