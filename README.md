# ForenDisk

ForenDisk is a comprehensive, automated digital forensic triage and disk image analysis framework. It performs automated parsing and analysis of raw disk images, integrity verification, file signature carving, string classification, IOC detection, web browser history parsing, log files auditing, risk assessment, and chain of custody tracking.

## Project Structure

```text
ForenDisk/
│
├── main.py                     # Command line interface (CLI)
├── config.py                   # Global configuration settings, weights, and magic bytes
├── generate_sample.py          # Evidence simulation and database pre-population
├── requirements.txt            # Python library dependencies
│
├── analyzer/                   # Core forensic analysis logic
│   ├── db.py                   # SQLite Database operations for case records
│   ├── custody.py              # Chain of Custody tracking
│   ├── hashing.py              # MD5 and SHA256 integrity verification
│   ├── metadata.py             # File system metadata extractor
│   ├── signatures.py           # File signatures database helper
│   ├── carving.py              # File carver for images, archives, docs, and databases
│   ├── strings.py              # Binary string extraction and regex classification
│   ├── ioc.py                  # Threat Intelligence and Indicators of Compromise detector
│   ├── browser.py              # Google Chrome and Firefox history/bookmark/cookie parser
│   ├── log_parser.py           # plaintext logs scanner
│   ├── risk.py                 # Risk scoring engine
│   ├── timeline.py             # Timeline compilation
│   └── report.py               # HTML, JSON, and PDF report generators
│
├── dashboard/                  # Forensic Dashboard
│   └── streamlit_app.py        # Interactive Streamlit UI
│
├── database/                   # SQLite databases (cases.db, known_hashes.db)
├── evidence/                   # Disk images and raw forensic data
├── reports/                    # Generated forensic reports
├── recovered/                  # Carved and extracted files from disk images
└── logs/                       # System activity logs
```

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Generate Simulated Evidence & Pre-populate Hashes
```bash
python generate_sample.py
```
This command generates a simulated raw disk image `evidence/sample.dd`, mock security logs `evidence/security_logs.log`, and populates `database/known_hashes.db`.

### 3. Initialize Case and Run Forensic Analysis (CLI)
Create a new case:
```bash
python main.py create-case --case-id CASE-001 --examiner Analyst --evidence-id DRIVE-A --notes "Suspect computer drive"
```

Analyze the disk image:
```bash
python main.py analyze --image evidence/sample.dd --case-id CASE-001 --original-hash <sha256_of_sample_dd>
```

### 4. Run the Streamlit Dashboard (GUI)
```bash
streamlit run dashboard/streamlit_app.py
```

## License
MIT License
