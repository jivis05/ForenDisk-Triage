"""
String Extraction & Classification Module
Extracts ASCII and Unicode strings from binary files and classifies them using Regex patterns.
"""

import re
import sys
import os

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db

def extract_strings_from_binary(data, min_length=4):
    """
    Extracts both ASCII and Unicode (UTF-16LE) strings from binary data.
    """
    strings = []
    
    # 1. Extract ASCII strings
    ascii_pattern = rb'[ -~]{' + str(min_length).encode() + rb',}'
    ascii_matches = re.findall(ascii_pattern, data)
    for match in ascii_matches:
        try:
            strings.append(match.decode('ascii').strip())
        except Exception:
            continue
            
    # 2. Extract UTF-16LE strings (common in Windows memory and registry)
    unicode_pattern = rb'(?:[ -~]\x00){' + str(min_length).encode() + rb',}'
    unicode_matches = re.findall(unicode_pattern, data)
    for match in unicode_matches:
        try:
            strings.append(match.decode('utf-16le').strip())
        except Exception:
            continue
            
    return list(set(strings))  # Deduplicate extracted strings

def classify_and_store_strings(image_path, evidence_id, max_bytes_to_read=5000000):
    """
    Reads up to max_bytes_to_read from the evidence file, extracts strings,
    categorizes them via regex, and saves the unique findings into the cases DB.
    """
    if not os.path.exists(image_path):
        print(f"[!] Evidence file not found for string extraction: {image_path}")
        return {}

    try:
        with open(image_path, 'rb') as f:
            data = f.read(max_bytes_to_read)
            
        print(f"[*] Extracting strings from first {len(data) / (1024*1024):.2f} MB of {image_path}...")
        raw_strings = extract_strings_from_binary(data)
        print(f"[+] Extracted {len(raw_strings)} unique raw strings.")
        
        # Categorized storage
        categorized_findings = {
            "Email": set(),
            "URL": set(),
            "IP Address": set(),
            "Windows Path": set(),
            "Private Key": set(),
            "Credit Card": set(),
            "Password Hint": set()
        }
        
        # Compile regex patterns
        email_re = re.compile(config.PATTERNS["email"])
        url_re = re.compile(config.PATTERNS["url"])
        ip_re = re.compile(config.PATTERNS["ip"])
        path_re = re.compile(config.PATTERNS["windows_path"])
        key_re = re.compile(config.PATTERNS["private_key"])
        cc_re = re.compile(config.PATTERNS["credit_card"])
        pwd_re = re.compile(config.PATTERNS["password_hint"])
        
        for s in raw_strings:
            # Check private keys (highest severity)
            if key_re.search(s):
                categorized_findings["Private Key"].add(s)
                continue
                
            # Check credit cards
            if cc_re.search(s):
                # Basic cleaning of separators
                cleaned_cc = re.sub(r'[ -]', '', s)
                if 13 <= len(cleaned_cc) <= 16:
                    categorized_findings["Credit Card"].add(s)
                continue
                
            # Check emails
            email_matches = email_re.findall(s)
            for m in email_matches:
                categorized_findings["Email"].add(m)
                
            # Check URLs
            url_matches = url_re.findall(s)
            for m in url_matches:
                categorized_findings["URL"].add(m)
                
            # Check IPs
            ip_matches = ip_re.findall(s)
            for m in ip_matches:
                # Validate octets
                octets = m.split('.')
                if all(0 <= int(o) <= 255 for o in octets):
                    categorized_findings["IP Address"].add(m)
                    
            # Check Windows paths
            path_matches = path_re.findall(s)
            for m in path_matches:
                categorized_findings["Windows Path"].add(m)
                
            # Check Password hints
            pwd_matches = pwd_re.findall(s)
            for m in pwd_matches:
                categorized_findings["Password Hint"].add(f"Potential Password Reference found in: '{s}'")
                
        # Store in cases database
        count = 0
        for category, values in categorized_findings.items():
            for val in values:
                # Basic context is the string itself
                db.add_extracted_string(evidence_id, category, val, context=f"Extracted from raw disk image strings.")
                count += 1
                
        print(f"[+] Classified and stored {count} forensic string artifacts.")
        
        # Convert sets to lists for JSON serialization / reporting
        report_findings = {cat: list(vals) for cat, vals in categorized_findings.items()}
        return report_findings
        
    except Exception as e:
        print(f"[!] Error in string extraction/classification: {e}")
        return {}
