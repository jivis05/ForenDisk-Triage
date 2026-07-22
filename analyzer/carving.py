"""
File Carving Module
Extracts deleted or embedded files from raw binary disk images using file signatures.
"""

import os
import sys
from datetime import datetime

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db
from analyzer import signatures

def carve_disk_image(image_path, case_id, evidence_id, examiner):
    """
    Carves files from a raw disk image based on known signatures.
    Saves recovered files to the recovered/<case_id>/ directory and registers them.
    """
    if not os.path.exists(image_path):
        print(f"[!] Evidence file not found for carving: {image_path}")
        return []

    print(f"[*] Starting carving on: {image_path}")
    
    # Create recovery directory for the case
    case_recovered_dir = os.path.join(config.RECOVERED_DIR, case_id)
    os.makedirs(case_recovered_dir, exist_ok=True)

    carved_findings = []
    
    try:
        with open(image_path, 'rb') as f:
            image_data = f.read()
            
        file_len = len(image_data)
        
        # Scan for each signature in config
        for file_type, info in config.FILE_SIGNATURES.items():
            header = info["header"]
            trailer = info["trailer"]
            ext = info["extension"]
            category = info["category"]
            default_size = info["default_size"]
            
            # Find all occurrences of header in the data
            offset = 0
            while True:
                idx = image_data.find(header, offset)
                if idx == -1:
                    break
                
                # We found a potential header at idx
                start_offset = idx
                end_offset = None
                
                # Check for trailer if one exists
                if trailer:
                    # Look for the trailer within the search window (start_offset to start_offset + default_size)
                    search_window = image_data[start_offset:min(start_offset + default_size, file_len)]
                    trailer_idx = search_window.find(trailer)
                    if trailer_idx != -1:
                        # Trailer found! Carve up to the end of the trailer
                        end_offset = start_offset + trailer_idx + len(trailer)
                
                # Fallback: if no trailer exists or it was not found, carve default size
                if end_offset is None:
                    end_offset = min(start_offset + default_size, file_len)
                
                # Extract carved file content
                carved_bytes = image_data[start_offset:end_offset]
                
                # Check confidence
                confidence = signatures.get_signature_confidence(file_type, carved_bytes)
                
                # Generate unique output filename
                filename = f"carved_0x{start_offset:08X}_{file_type.lower().replace(' ', '_')}{ext}"
                out_path = os.path.join(case_recovered_dir, filename)
                
                # Save carved file
                with open(out_path, 'wb') as carved_f:
                    carved_f.write(carved_bytes)
                
                # Relative path for report integrity
                relative_path = os.path.relpath(out_path, config.BASE_DIR)
                
                # Log findings to DB
                db.add_carved_file(
                    evidence_id=evidence_id,
                    offset=start_offset,
                    hex_offset=f"0x{start_offset:08X}",
                    file_type=file_type,
                    category=category,
                    recovered_path=relative_path,
                    confidence=confidence
                )
                
                # Add to timeline
                now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                db.add_timeline_event(
                    evidence_id=evidence_id,
                    timestamp=now_str,
                    source="Carver",
                    artifact=file_type,
                    action="Recovered",
                    description=f"Recovered {file_type} from offset 0x{start_offset:X} ({category}). Confidence: {confidence}."
                )
                
                carved_findings.append({
                    'offset': start_offset,
                    'hex_offset': f"0x{start_offset:08X}",
                    'type': file_type,
                    'category': category,
                    'path': relative_path,
                    'confidence': confidence
                })
                
                # Increment offset to avoid infinite loop
                offset = start_offset + len(header)
                
    except Exception as e:
        print(f"[!] Error during carving: {e}")
        
    print(f"[+] Carving completed. Recovered {len(carved_findings)} file(s).")
    return carved_findings
