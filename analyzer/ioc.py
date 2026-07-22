"""
Indicator of Compromise (IOC) Detection Module
Identifies threat signatures such as malicious IPs, domains, Base64 blobs, and encoded PowerShell commands.
"""

import base64
import re
import sys
import os

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db

# List of known threat indicators (simulated intelligence)
SUSPICIOUS_IPS = {
    "185.220.101.42": "Known Tor Exit Node",
    "45.227.254.10": "Active Mirai Botnet C2",
    "198.51.100.75": "Suspected Ransomware Distribution Host",
    "203.0.113.199": "APT group Command & Control"
}

SUSPICIOUS_DOMAINS = {
    "evilhacker.xyz": "Phishing Gateway",
    "c2-command-control.net": "Cobalt Strike Beacon Target",
    "updates-microsoft.com": "Typosquatted Domain (Malware Host)",
    "ransomware-payment.onion": "Tor-based Ransomware Portal"
}

def scan_for_iocs(evidence_id):
    """
    Scans the extracted strings in the database for threat indicators.
    Decodes PowerShell base64 payloads and identifies malicious IPs/domains.
    """
    print(f"[*] Scanning for Indicators of Compromise (IOCs) on evidence: {evidence_id}...")
    
    # Retrieve all extracted strings for the evidence
    extracted = db.get_extracted_strings(evidence_id)
    
    found_iocs = []
    
    # Patterns for base64 and PowerShell detection
    ps_pattern = re.compile(r'(?i)(?:powershell|pwsh)(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-e)\s+([A-Za-z0-9+/=]{16,})')
    b64_generic_pattern = re.compile(r'\b[A-Za-z0-9+/]{24,}={0,2}\b')

    for entry in extracted:
        val = entry['value']
        
        # 1. Check IP addresses
        if entry['category'] == "IP Address":
            if val in SUSPICIOUS_IPS:
                threat = SUSPICIOUS_IPS[val]
                db.add_ioc_finding(evidence_id, "IP Address", val, f"Malicious IP: {threat}")
                found_iocs.append({"type": "IP Address", "value": val, "indicator": threat})
                
        # 2. Check URLs and Domains
        elif entry['category'] == "URL":
            for domain, threat in SUSPICIOUS_DOMAINS.items():
                if domain in val:
                    db.add_ioc_finding(evidence_id, "URL/Domain", val, f"Malicious Domain Match: {threat}")
                    found_iocs.append({"type": "URL/Domain", "value": val, "indicator": threat})
                    
        # 3. Check for Encoded PowerShell
        ps_match = ps_pattern.search(val)
        if ps_match:
            b64_str = ps_match.group(1)
            decoded_cmd = decode_powershell_b64(b64_str)
            indicator = f"Encoded PowerShell Command: {decoded_cmd}"
            db.add_ioc_finding(evidence_id, "PowerShell Command", val, indicator)
            found_iocs.append({"type": "PowerShell Command", "value": val, "indicator": indicator})
            
        # 4. Check for high-value generic Base64 blobs
        elif b64_generic_pattern.search(val):
            # Check if this string is a base64 string
            b64_match = b64_generic_pattern.search(val).group(0)
            try:
                # Try decoding to see if it is plain text
                decoded_bytes = base64.b64decode(b64_match)
                decoded_text = decoded_bytes.decode('utf-8', errors='ignore')
                
                # If decoded text has printable characters and length > 8, log it
                printable_len = len([c for c in decoded_text if 32 <= ord(c) <= 126 or c in '\r\n\t'])
                if printable_len > 8 and len(decoded_text) > 8:
                    indicator = f"Decoded Base64 Blob: '{decoded_text[:100]}...'"
                    db.add_ioc_finding(evidence_id, "Base64 Blob", val, indicator)
                    found_iocs.append({"type": "Base64 Blob", "value": val, "indicator": indicator})
            except Exception:
                pass
                
        # 5. Check if string matches private keys
        elif entry['category'] == "Private Key":
            indicator = "Exposed Private Key File"
            db.add_ioc_finding(evidence_id, "Private Key", val, indicator)
            found_iocs.append({"type": "Private Key", "value": val, "indicator": indicator})
            
    print(f"[+] IOC Scan completed. Found {len(found_iocs)} threat indicators.")
    return found_iocs

def decode_powershell_b64(b64_str):
    """
    PowerShell uses UTF-16LE (Unicode) encoding for its base64 payloads.
    This helper handles decoding it into a normal ASCII/UTF-8 string.
    """
    try:
        # Pad base64 string
        missing_padding = len(b64_str) % 4
        if missing_padding:
            b64_str += '=' * (4 - missing_padding)
            
        decoded_bytes = base64.b64decode(b64_str)
        # Attempt UTF-16LE first
        try:
            return decoded_bytes.decode('utf-16le').strip()
        except Exception:
            return decoded_bytes.decode('utf-8', errors='ignore').strip()
    except Exception as e:
        return f"[Error decoding payload: {e}]"
