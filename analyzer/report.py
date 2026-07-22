"""
Forensic Report Generator Module
Compiles case findings and outputs structured JSON, custom CSS-styled HTML, and letter-format PDFs.
"""

import os
import sys
import json
import html
from datetime import datetime

# Add root folder to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db

# ReportLab imports
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

def compile_case_data(case_id, evidence_id):
    """Gathers all case and evidence information into a unified dictionary."""
    case_info = db.get_case(case_id)
    evidence_info = db.get_evidence(evidence_id)
    custody_history = db.get_custody_log(case_id, evidence_id)
    carved_files = db.get_carved_files(evidence_id)
    strings_found = db.get_extracted_strings(evidence_id)
    iocs = db.get_ioc_findings(evidence_id)
    browser_data = db.get_browser_artifacts(evidence_id)
    log_events = db.get_log_events(evidence_id)
    timeline_events = db.get_timeline(evidence_id)
    
    # Calculate risk details in memory
    from analyzer import risk
    risk_data = risk.calculate_evidence_risk(evidence_id)
    
    return {
        "generated_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "case": case_info,
        "evidence": evidence_info,
        "risk": risk_data,
        "custody": custody_history,
        "carved": carved_files,
        "strings": strings_found,
        "iocs": iocs,
        "browser": browser_data,
        "logs": log_events,
        "timeline": timeline_events
    }

def generate_json_report(data, out_dir):
    """Outputs case data to structured JSON."""
    filename = f"report_{data['case']['case_id']}_{data['evidence']['evidence_id']}.json"
    out_path = os.path.join(out_dir, filename)
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=4)
    print(f"[+] JSON report saved to: {out_path}")
    return out_path

def generate_html_report(data, out_dir):
    """Outputs case data to a styled HTML report with cyber aesthetics."""
    filename = f"report_{data['case']['case_id']}_{data['evidence']['evidence_id']}.html"
    out_path = os.path.join(out_dir, filename)
    
    # Pre-process lists into tabular HTML representation
    custody_rows = ""
    for c in data["custody"]:
        custody_rows += f"<tr><td>{c['timestamp']}</td><td>{c['user']}</td><td>{c['action']}</td><td>{c['remarks']}</td></tr>"
        
    carved_rows = ""
    for f in data["carved"]:
        carved_rows += f"<tr><td>{f['hex_offset']}</td><td>{f['type']}</td><td>{f['category']}</td><td><code>{f['recovered_path']}</code></td><td>{f['confidence']}</td></tr>"
        
    ioc_rows = ""
    for i in data["iocs"]:
        ioc_rows += f"<tr><td><span class='badge bad'>{i['type']}</span></td><td><code>{html.escape(i['value'])}</code></td><td>{html.escape(i['threat_indicator'])}</td></tr>"
        
    string_rows = ""
    # Only show top 100 strings to keep HTML size reasonable
    for s in data["strings"][:100]:
        string_rows += f"<tr><td>{s['category']}</td><td><code>{html.escape(s['value'])}</code></td></tr>"
        
    timeline_rows = ""
    for t in data["timeline"]:
        timeline_rows += f"<tr><td>{t['timestamp']}</td><td>{t['source']}</td><td>{t['artifact']}</td><td>{t['action']}</td><td>{html.escape(t['description'])}</td></tr>"

    browser_rows = ""
    for b in data["browser"]:
        browser_rows += f"<tr><td>{b['browser']}</td><td>{b['type']}</td><td><code>{html.escape(b['url'])}</code></td><td>{html.escape(b['title'])}</td><td>{b['timestamp']}</td></tr>"
        
    log_rows = ""
    for l in data["logs"]:
        log_rows += f"<tr><td>{l['timestamp']}</td><td><span class='badge'>{l['event_type']}</span></td><td>{l['user']}</td><td>{html.escape(l['details'])}</td><td>{l['source_log']}</td></tr>"

    risk_badge = "low"
    if data["risk"]["level"] == "CRITICAL":
        risk_badge = "critical"
    elif data["risk"]["level"] == "HIGH":
        risk_badge = "high"
    elif data["risk"]["level"] == "MEDIUM":
        risk_badge = "medium"

    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>ForenDisk Forensic Report - {data['case']['case_id']}</title>
        <style>
            :root {{
                --bg-color: #0d1117;
                --card-bg: #161b22;
                --text-color: #c9d1d9;
                --text-muted: #8b949e;
                --primary: #58a6ff;
                --success: #3fb950;
                --warning: #d29922;
                --danger: #f85149;
                --critical: #8e1c19;
                --border-color: #30363d;
            }}
            body {{
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
                background-color: var(--bg-color);
                color: var(--text-color);
                line-height: 1.5;
                margin: 0;
                padding: 20px;
            }}
            .container {{
                max-width: 1200px;
                margin: 0 auto;
            }}
            header {{
                border-bottom: 2px solid var(--border-color);
                padding-bottom: 20px;
                margin-bottom: 30px;
                display: flex;
                justify-content: space-between;
                align-items: center;
            }}
            h1 {{ color: var(--primary); margin: 0; font-size: 2.2rem; }}
            h2 {{ color: var(--primary); border-bottom: 1px solid var(--border-color); padding-bottom: 8px; margin-top: 40px; }}
            .card {{
                background-color: var(--card-bg);
                border: 1px solid var(--border-color);
                border-radius: 6px;
                padding: 20px;
                margin-bottom: 20px;
            }}
            .grid {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
                gap: 20px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 10px;
                margin-bottom: 20px;
            }}
            th, td {{
                border: 1px solid var(--border-color);
                padding: 10px;
                text-align: left;
                font-size: 0.9rem;
            }}
            th {{
                background-color: #21262d;
                color: #f0f6fc;
            }}
            tr:nth-child(even) {{
                background-color: #0f141c;
            }}
            code {{
                font-family: ui-monospace, SFMono-Regular, SF Mono, Menlo, Monaco, Consolas, monospace;
                background-color: rgba(110, 118, 129, 0.2);
                padding: 0.2em 0.4em;
                border-radius: 6px;
                font-size: 85%;
                word-break: break-all;
            }}
            .badge {{
                display: inline-block;
                padding: 2px 8px;
                font-size: 11px;
                font-weight: 600;
                line-height: 1.5;
                border-radius: 2em;
                text-transform: uppercase;
                background-color: var(--primary);
                color: #000;
            }}
            .badge.low {{ background-color: var(--success); color: #fff; }}
            .badge.medium {{ background-color: var(--warning); color: #000; }}
            .badge.high {{ background-color: var(--danger); color: #fff; }}
            .badge.critical {{ background-color: var(--critical); color: #fff; }}
            .badge.bad {{ background-color: var(--danger); color: #fff; }}
            .risk-meter {{
                display: flex;
                align-items: center;
                gap: 15px;
            }}
            .risk-score {{
                font-size: 3rem;
                font-weight: bold;
                line-height: 1;
            }}
            .risk-score.low {{ color: var(--success); }}
            .risk-score.medium {{ color: var(--warning); }}
            .risk-score.high {{ color: var(--danger); }}
            .risk-score.critical {{ color: var(--critical); }}
        </style>
    </head>
    <body>
        <div class="container">
            <header>
                <div>
                    <h1>ForenDisk Digital Forensic Report</h1>
                    <span style="color: var(--text-muted)">Automated Triage & Disk Image Analysis Framework</span>
                </div>
                <div class="risk-meter">
                    <div>
                        <div class="risk-score {risk_badge}">{data['risk']['score']}/100</div>
                        <div style="text-align: center;"><span class="badge {risk_badge}">{data['risk']['level']} RISK</span></div>
                    </div>
                </div>
            </header>

            <div class="grid">
                <div class="card">
                    <h3>Case Information</h3>
                    <p><strong>Case ID:</strong> {data['case']['case_id']}</p>
                    <p><strong>Examiner:</strong> {data['case']['examiner']}</p>
                    <p><strong>Acquisition Date:</strong> {data['case']['acquisition_date']}</p>
                    <p><strong>Notes:</strong> {data['case']['notes']}</p>
                </div>
                <div class="card">
                    <h3>Evidence Attributes</h3>
                    <p><strong>Evidence ID:</strong> {data['evidence']['evidence_id']}</p>
                    <p><strong>File Path:</strong> <code>{data['evidence']['file_path']}</code></p>
                    <p><strong>Size:</strong> {round(data['evidence']['file_size'] / (1024*1024), 2)} MB</p>
                    <p><strong>MD5:</strong> <code>{data['evidence']['md5']}</code></p>
                    <p><strong>SHA-256:</strong> <code>{data['evidence']['sha256']}</code></p>
                    <p><strong>Integrity Check:</strong> <span class="badge low">{data['evidence']['integrity_status']}</span></p>
                </div>
            </div>

            <h2>Chain of Custody History</h2>
            <table>
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>User</th>
                        <th>Action</th>
                        <th>Remarks</th>
                    </tr>
                </thead>
                <tbody>
                    {custody_rows}
                </tbody>
            </table>

            <h2>Risk Assessment Findings</h2>
            <table>
                <thead>
                    <tr>
                        <th>Finding Category</th>
                        <th>Weight</th>
                        <th>Subtotal Impact</th>
                    </tr>
                </thead>
                <tbody>
                    {"".join(f"<tr><td>{f['Finding']}</td><td>+{f['Weight']}</td><td>{f['Subtotal']}</td></tr>" for f in data['risk']['findings'])}
                </tbody>
            </table>

            <h2>Indicators of Compromise (IOC) Scan</h2>
            {f"<table><thead><tr><th>Type</th><th>Value</th><th>Intelligence Indicator</th></tr></thead><tbody>{ioc_rows}</tbody></table>" if ioc_rows else "<p>No threat IOCs detected.</p>"}

            <h2>Carved Files Recovery</h2>
            {f"<table><thead><tr><th>Offset</th><th>Signature Match</th><th>Category</th><th>Saved Path</th><th>Verification Confidence</th></tr></thead><tbody>{carved_rows}</tbody></table>" if carved_rows else "<p>No carved files recovered.</p>"}

            <h2>Unified Forensic Timeline</h2>
            <table>
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>Source Module</th>
                        <th>Artifact Type</th>
                        <th>Action</th>
                        <th>Description Details</th>
                    </tr>
                </thead>
                <tbody>
                    {timeline_rows}
                </tbody>
            </table>

            <h2>Extracted Log Activities</h2>
            {f"<table><thead><tr><th>Timestamp</th><th>Event Type</th><th>Account</th><th>Details</th><th>Source Log</th></tr></thead><tbody>{log_rows}</tbody></table>" if log_rows else "<p>No log events discovered.</p>"}

            <h2>Extracted Browser Activities</h2>
            {f"<table><thead><tr><th>Browser</th><th>Type</th><th>URL</th><th>Title</th><th>Timestamp</th></tr></thead><tbody>{browser_rows}</tbody></table>" if browser_rows else "<p>No browser artifacts discovered.</p>"}

            <h2>Extracted Strings Sample (Top 100)</h2>
            <table>
                <thead>
                    <tr>
                        <th>Category</th>
                        <th>Value</th>
                    </tr>
                </thead>
                <tbody>
                    {string_rows}
                </tbody>
            </table>
            
            <footer style="margin-top: 50px; text-align: center; border-top: 1px solid var(--border-color); padding-top: 20px; color: var(--text-muted)">
                Generated automatically by ForenDisk Triage Engine on {data['generated_at']}
            </footer>
        </div>
    </body>
    </html>
    """
    
    with open(out_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    print(f"[+] HTML report saved to: {out_path}")
    return out_path

def generate_pdf_report(data, out_dir):
    """Outputs case data to a styled PDF using ReportLab."""
    if not HAS_REPORTLAB:
        print("[!] reportlab is not installed. Skipping PDF report generation.")
        return None
        
    filename = f"report_{data['case']['case_id']}_{data['evidence']['evidence_id']}.pdf"
    out_path = os.path.join(out_dir, filename)
    
    # Initialize Document
    doc = SimpleDocTemplate(out_path, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    story = []
    
    # Styles
    styles = getSampleStyleSheet()
    
    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#002B49')
    )
    
    h1_style = ParagraphStyle(
        'H1Style',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#002B49'),
        spaceBefore=14,
        spaceAfter=6,
        keepWithNext=True
    )
    
    normal_style = ParagraphStyle(
        'NormalStyle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor('#333333')
    )
    
    code_style = ParagraphStyle(
        'CodeStyle',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=7,
        leading=9,
        textColor=colors.HexColor('#0d1117')
    )

    def p(text, is_code=False):
        # Escape HTML and return paragraph
        escaped = html.escape(str(text))
        return Paragraph(escaped, code_style if is_code else normal_style)

    # Title Banner
    story.append(Paragraph("FORENDISK DIGITAL FORENSIC REPORT", title_style))
    story.append(Paragraph("Automated Disk Image Triage and Threat Verification", normal_style))
    story.append(Spacer(1, 15))
    
    # Meta Details (Case & Evidence)
    meta_data = [
        [Paragraph("<b>CASE INFORMATION</b>", normal_style), Paragraph("<b>EVIDENCE DETAILS</b>", normal_style)],
        [p(f"Case ID: {data['case']['case_id']}"), p(f"Evidence ID: {data['evidence']['evidence_id']}")],
        [p(f"Examiner: {data['case']['examiner']}"), p(f"File Path: {data['evidence']['file_path']}")],
        [p(f"Acquisition: {data['case']['acquisition_date']}"), p(f"Size: {round(data['evidence']['file_size'] / (1024*1024), 2)} MB")],
        [p(f"Notes: {data['case']['notes']}"), p(f"Integrity Status: {data['evidence']['integrity_status']}")],
        [p(""), p(f"SHA-256: {data['evidence']['sha256']}")],
        [p(""), p(f"Risk Score: {data['risk']['score']}/100 ({data['risk']['level']} RISK)")],
    ]
    t_meta = Table(meta_data, colWidths=[260, 280])
    t_meta.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#EEEEEE')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 15))
    
    # 1. Chain of Custody
    story.append(Paragraph("1. Chain of Custody Log", h1_style))
    custody_data = [[Paragraph("<b>Time</b>", normal_style), Paragraph("<b>User</b>", normal_style), Paragraph("<b>Action</b>", normal_style), Paragraph("<b>Remarks</b>", normal_style)]]
    for c in data["custody"]:
        custody_data.append([p(c['timestamp']), p(c['user']), p(c['action']), p(c['remarks'])])
    t_custody = Table(custody_data, colWidths=[90, 80, 150, 220])
    t_custody.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#EEEEEE')),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('TOPPADDING', (0,0), (-1,-1), 3),
        ('BOTTOMPADDING', (0,0), (-1,-1), 3),
    ]))
    story.append(t_custody)
    
    # 2. Risk Assessment Findings
    story.append(Paragraph("2. Risk Assessment Breakdown", h1_style))
    risk_rows = [[Paragraph("<b>Finding Detail</b>", normal_style), Paragraph("<b>Threat Weight</b>", normal_style), Paragraph("<b>Impact Score</b>", normal_style)]]
    for f in data["risk"]["findings"]:
        risk_rows.append([p(f['Finding']), p(f"+{f['Weight']}"), p(f['Subtotal'])])
    t_risk = Table(risk_rows, colWidths=[360, 90, 90])
    t_risk.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#EEEEEE')),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
        ('TOPPADDING', (0,0), (-1,-1), 3),
        ('BOTTOMPADDING', (0,0), (-1,-1), 3),
    ]))
    story.append(t_risk)
    
    # 3. Threat Indicators (IOCs)
    if data["iocs"]:
        story.append(Paragraph("3. Indicators of Compromise (IOC) Matches", h1_style))
        ioc_data = [[Paragraph("<b>Type</b>", normal_style), Paragraph("<b>Detected Value</b>", normal_style), Paragraph("<b>Threat Intel Definition</b>", normal_style)]]
        for i in data["iocs"]:
            ioc_data.append([p(i['type']), p(i['value'], is_code=True), p(i['threat_indicator'])])
        t_ioc = Table(ioc_data, colWidths=[90, 200, 250])
        t_ioc.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#EEEEEE')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
        ]))
        story.append(t_ioc)
        
    # Page Break for details
    story.append(PageBreak())
    
    # 4. Carved Files
    if data["carved"]:
        story.append(Paragraph("4. Carved Files List", h1_style))
        carved_data = [[Paragraph("<b>Offset</b>", normal_style), Paragraph("<b>Signature Type</b>", normal_style), Paragraph("<b>Category</b>", normal_style), Paragraph("<b>Extracted File Path</b>", normal_style), Paragraph("<b>Conf.</b>", normal_style)]]
        for f in data["carved"]:
            carved_data.append([p(f['hex_offset']), p(f['type']), p(f['category']), p(f['recovered_path'], is_code=True), p(f['confidence'])])
        t_carved = Table(carved_data, colWidths=[70, 110, 80, 230, 50])
        t_carved.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#EEEEEE')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('TOPPADDING', (0,0), (-1,-1), 3),
            ('BOTTOMPADDING', (0,0), (-1,-1), 3),
        ]))
        story.append(t_carved)
        
    # 5. Timeline Events
    story.append(Paragraph("5. Sorted Unified Event Timeline", h1_style))
    timeline_data = [[Paragraph("<b>Timestamp</b>", normal_style), Paragraph("<b>Source</b>", normal_style), Paragraph("<b>Artifact</b>", normal_style), Paragraph("<b>Action</b>", normal_style), Paragraph("<b>Description Details</b>", normal_style)]]
    for t in data["timeline"][:150]: # Cap table at 150 entries to avoid massive PDF size
        timeline_data.append([p(t['timestamp']), p(t['source']), p(t['artifact']), p(t['action']), p(t['description'])])
    t_timeline = Table(timeline_data, colWidths=[90, 70, 90, 90, 200])
    t_timeline.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#EEEEEE')),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CCCCCC')),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('TOPPADDING', (0,0), (-1,-1), 2),
        ('BOTTOMPADDING', (0,0), (-1,-1), 2),
    ]))
    story.append(t_timeline)
    
    # Build PDF Document
    try:
        doc.build(story)
        print(f"[+] PDF report saved to: {out_path}")
        return out_path
    except Exception as e:
        print(f"[!] Error building PDF: {e}")
        return None

def generate_reports(case_id, evidence_id, out_dir=config.REPORTS_DIR):
    """Generates JSON, HTML, and PDF reports in the reports folder."""
    data = compile_case_data(case_id, evidence_id)
    
    json_path = generate_json_report(data, out_dir)
    html_path = generate_html_report(data, out_dir)
    pdf_path = generate_pdf_report(data, out_dir)
    
    return {
        "json": json_path,
        "html": html_path,
        "pdf": pdf_path
    }
