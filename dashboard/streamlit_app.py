"""
ForenDisk Interactive Forensic Dashboard
A high-fidelity Streamlit UI for case management, triage analysis, and visual reporting.
"""

import streamlit as st
import pandas as pd
import altair as alt
import sqlite3
import os
import sys
from datetime import datetime

# Add root folder to sys.path to import analyzer modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from analyzer import db
from analyzer import hashing
from analyzer import custody
from analyzer import carving
from analyzer import strings
from analyzer import ioc
from analyzer import risk
from analyzer import timeline
from analyzer import browser
from analyzer import log_parser
from analyzer import report

# Page Configuration
st.set_page_config(
    page_title="ForenDisk Forensic Workstation",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Dark Cyber Theme Inject CSS
st.markdown("""
<style>
    /* Global Styles */
    .stApp {
        background-color: #0d1117;
        color: #c9d1d9;
    }
    
    /* Headers */
    h1, h2, h3 {
        color: #58a6ff !important;
        font-family: 'Outfit', 'Inter', sans-serif;
    }
    
    /* Metrics block styling */
    div[data-testid="stMetricValue"] {
        font-size: 2.2rem;
        font-weight: 700;
        color: #58a6ff;
    }
    
    /* Custom Badge elements */
    .f-badge {
        display: inline-block;
        padding: 4px 12px;
        font-size: 12px;
        font-weight: 600;
        border-radius: 12px;
        text-transform: uppercase;
        margin: 2px;
    }
    .badge-verified { background-color: #238636; color: #ffffff; }
    .badge-failed { background-color: #da3633; color: #ffffff; }
    .badge-unverified { background-color: #8b949e; color: #ffffff; }
    
    /* Risk Levels */
    .risk-low { color: #2ea043 !important; }
    .risk-medium { color: #d29922 !important; }
    .risk-high { color: #f85149 !important; }
    .risk-critical { color: #ff7b72 !important; background-color: #8e1c19; padding: 10px; border-radius: 6px; }
</style>
""", unsafe_allow_html=True)

# Helper function to refresh active lists
def refresh_data():
    db.init_db()

refresh_data()

# ----------------- SIDEBAR CASE MANAGEMENT -----------------
st.sidebar.image("https://img.icons8.com/nolan/96/database.png", width=60)
st.sidebar.title("ForenDisk Triage")
st.sidebar.markdown("*Automated Digital Forensic Workstation*")
st.sidebar.divider()

# Case Selection
st.sidebar.subheader("Folder Case Files")
all_cases = db.get_all_cases()
case_options = [c['case_id'] for c in all_cases]

# Handle new case creation in Sidebar
with st.sidebar.expander("➕ Register New Case"):
    new_case_id = st.text_input("New Case ID", placeholder="CASE-001")
    new_examiner = st.text_input("Examiner Name", placeholder="Analyst")
    new_notes = st.text_area("Investigation Notes", placeholder="Suspect workstation image triage...")
    if st.button("Create Case"):
        if new_case_id and new_examiner:
            if db.add_case(new_case_id, new_examiner, new_notes):
                custody.record_custody_event(new_case_id, None, new_examiner, "Case Created", f"Case {new_case_id} registered via Dashboard.")
                st.success("Case registered!")
                st.rerun()
            else:
                st.error("Case ID already exists.")
        else:
            st.warning("Please fill Case ID and Examiner name.")

if not case_options:
    st.info("No active cases in database. Please register a case in the sidebar to begin.")
    st.stop()

# Dropdown selection of case
active_case_id = st.sidebar.selectbox("Active Case File", case_options)
case_details = db.get_case(active_case_id)
st.sidebar.markdown(f"**Examiner:** `{case_details['examiner']}`")
st.sidebar.markdown(f"**Initialized:** `{case_details['created_at']}`")
st.sidebar.divider()

# Evidence Selection
st.sidebar.subheader("Evidence Records")
evidence_list = db.get_evidence_for_case(active_case_id)
evidence_options = [e['evidence_id'] for e in evidence_list]

# Register New Evidence
with st.sidebar.expander("➕ Import Evidence Image"):
    new_ev_id = st.text_input("Evidence ID", placeholder="DRIVE-A")
    new_ev_path = st.text_input("Image File Path", placeholder="evidence/sample.dd")
    new_original_hash = st.text_input("Acquisition SHA-256 (Optional)")
    
    if st.button("Register & Verify"):
        if new_ev_id and new_ev_path:
            if not os.path.exists(new_ev_path):
                st.error("File path does not exist on host system.")
            else:
                # Add evidence and log hashes
                st.info("Calculating cryptographic hashes...")
                md5, sha256 = hashing.calculate_hashes(new_ev_path)
                integrity = hashing.verify_integrity(sha256, new_original_hash)
                
                # Check file size
                stat = os.stat(new_ev_path)
                file_size = stat.st_size
                
                # Detect type
                with open(new_ev_path, 'rb') as f:
                    header = f.read(16)
                type_name, _ = config.FILE_SIGNATURES.get("JPEG Image") or (None, None) # placeholder logic
                from analyzer import signatures
                type_name, _ = signatures.detect_file_type(header)
                detected_type = type_name if type_name else "Unknown Disk Image"
                
                # Save
                success = db.add_evidence(
                    evidence_id=new_ev_id,
                    case_id=active_case_id,
                    file_path=os.path.abspath(new_ev_path),
                    md5=md5,
                    sha256=sha256,
                    original_sha256=new_original_hash,
                    integrity_status=integrity,
                    file_size=file_size,
                    detected_type=detected_type
                )
                if success:
                    custody.record_custody_event(
                        active_case_id, new_ev_id, case_details['examiner'], 
                        "Evidence Registered", f"File path: {new_ev_path}. SHA-256: {sha256}. Status: {integrity}"
                    )
                    st.success("Evidence Registered!")
                    st.rerun()
                else:
                    st.error("Failed to register evidence database entry.")
        else:
            st.warning("Evidence ID and Path are required.")

if not evidence_options:
    st.warning("No evidence registered for this case. Register an evidence image in the sidebar to proceed.")
    st.stop()

active_evidence_id = st.sidebar.selectbox("Active Evidence", evidence_options)
evidence_details = db.get_evidence(active_evidence_id)

st.sidebar.divider()

# Analyze Trigger Button
st.sidebar.subheader("Forensic Pipeline")
if st.sidebar.button("⚡ Run Full Triage Analysis", width="stretch"):
    with st.spinner("Executing triage suite... Sector Carving, IOC Matching, Log/Browser Auditing"):
        # We can call the pipeline modules directly
        image_path = evidence_details['file_path']
        examiner = case_details['examiner']
        
        # 1. Carve
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "File Carving Started")
        carving.carve_disk_image(image_path, active_case_id, active_evidence_id, examiner)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "File Carving Completed")
        
        # 2. Strings
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "String Analysis Started")
        strings.classify_and_store_strings(image_path, active_evidence_id)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "String Analysis Completed")
        
        # 3. IOC Scan
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Threat IOC Scan Started")
        ioc.scan_for_iocs(active_evidence_id)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Threat IOC Scan Completed")
        
        # 4. Browser
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Browser Audit Started")
        carved_dir = os.path.join(config.RECOVERED_DIR, active_case_id)
        browser.scan_carved_for_browser_data(carved_dir, active_evidence_id)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Browser Audit Completed")
        
        # 5. Logs
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Log File Audit Started")
        log_count = 0
        # Scan carved dir for logs
        if os.path.exists(carved_dir):
            for root, _, files in os.walk(carved_dir):
                for file in files:
                    if file.endswith('.log') or file.endswith('.txt') or file.endswith('.evtx'):
                        full_p = os.path.join(root, file)
                        evt = log_parser.parse_log_file(full_p, active_evidence_id)
                        log_count += len(evt)
        # Scan evidence dir for general logs (to parse mock logs)
        mock_log = os.path.join(config.EVIDENCE_DIR, "security_logs.log")
        if os.path.exists(mock_log):
            evt = log_parser.parse_log_file(mock_log, active_evidence_id)
            log_count += len(evt)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Log File Audit Completed", f"Parsed logs count: {log_count}")
        
        # 6. Timeline
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Timeline Generation Started")
        timeline.compile_evidence_timeline(active_evidence_id, image_path)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Timeline Generation Completed")
        
        # 7. Risk Engine
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Risk Calculation Started")
        risk.calculate_evidence_risk(active_evidence_id)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Risk Calculation Completed")
        
        # 8. Reports Export
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Reports Export Started")
        report.generate_reports(active_case_id, active_evidence_id)
        custody.record_custody_event(active_case_id, active_evidence_id, examiner, "Reports Export Completed")
        
        st.success("Triage execution completed successfully!")
        st.rerun()

# ----------------- CENTRAL APP DASHBOARD -----------------

st.title("🔍 ForenDisk Forensic Dashboard")
st.markdown("Automated Digital Forensic Triage and Disk Image Analysis Framework")
st.divider()

# Fetch active statistics from database
carved_files = db.get_carved_files(active_evidence_id)
strings_found = db.get_extracted_strings(active_evidence_id)
iocs_found = db.get_ioc_findings(active_evidence_id)
browser_history = db.get_browser_artifacts(active_evidence_id)
log_events = db.get_log_events(active_evidence_id)
custody_log = db.get_custody_log(active_case_id, active_evidence_id)
timeline_events = db.get_timeline(active_evidence_id)
risk_profile = risk.calculate_evidence_risk(active_evidence_id)

# 1. Summary Cards row
col1, col2, col3, col4 = st.columns(4)

with col1:
    size_mb = round(evidence_details['file_size'] / (1024 * 1024), 2)
    st.metric(label="Evidence Size", value=f"{size_mb} MB", delta=f"{evidence_details['detected_type']}")
    
with col2:
    st.metric(label="Carved Artifacts", value=f"{len(carved_files)} Files")

with col3:
    st.metric(label="Threat IOCs Detected", value=f"{len(iocs_found)} Hits")

with col4:
    # Color code risk assessment
    risk_lvl = risk_profile['level']
    st.metric(label="Triage Risk Score", value=f"{risk_profile['score']}/100", delta=risk_lvl, delta_color="inverse")

# 2. Risk Level and Details
r_col1, r_col2 = st.columns([2, 3])

with r_col1:
    st.subheader("Triage Threat Score")
    score = risk_profile['score']
    lvl = risk_profile['level']
    
    # Render custom visual risk card
    color_map = {"CRITICAL": "#ff7b72", "HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#2ea043"}
    hex_color = color_map.get(lvl, "#c9d1d9")
    
    st.markdown(f"""
    <div style="background-color:#161b22; border: 2px solid {hex_color}; padding:25px; border-radius:10px; text-align:center;">
        <span style="font-size:1.5rem; text-transform:uppercase; letter-spacing:1px; color:#8b949e;">Threat Severity</span>
        <h1 style="font-size:4.5rem; color:{hex_color}; margin:10px 0;">{score}</h1>
        <div style="background-color:{hex_color}; color:#000000; font-weight:800; font-size:1.4rem; padding:8px 0; border-radius:6px; text-transform:uppercase;">
            {lvl}
        </div>
    </div>
    """, unsafe_allow_html=True)
    
with r_col2:
    st.subheader("Risk Contributions Breakdown")
    if risk_profile['findings']:
        df_risk = pd.DataFrame(risk_profile['findings'])
        
        # Plot weights using Altair
        chart = alt.Chart(df_risk).mark_bar(color='#58a6ff').encode(
            x=alt.X('Subtotal:Q', title='Contribution Score Impact'),
            y=alt.Y('Finding:N', sort='-x', title='Finding Type'),
            tooltip=['Finding', 'Weight', 'Subtotal']
        ).properties(height=180)
        st.altair_chart(chart, width="stretch")
    else:
        st.info("No threat findings to analyze. Click 'Run Full Triage Analysis' to generate data.")

st.divider()

# Main Interactive tabs
tab_overview, tab_carver, tab_strings, tab_audits, tab_timeline, tab_custody, tab_reports = st.tabs([
    "📂 Evidence Profile", 
    "📁 Carved Artifacts", 
    "🏷️ Threat IOCs & Strings", 
    "💻 System Audits (Log/Browser)",
    "⏰ Event Timeline",
    "📜 Chain of Custody",
    "📄 Report Center"
])

# Tab 1: Evidence profile
with tab_overview:
    st.subheader("Evidence Integrity & Registry Profile")
    st.markdown(f"**Evidence File:** `{evidence_details['file_path']}`")
    
    o_col1, o_col2 = st.columns(2)
    with o_col1:
        st.markdown(f"**MD5 Hash:** `{evidence_details['md5']}`")
        st.markdown(f"**Calculated SHA-256:** `{evidence_details['sha256']}`")
        
    with o_col2:
        original = evidence_details['original_sha256'] if evidence_details['original_sha256'] else "Not Provided"
        st.markdown(f"**Acquisition SHA-256:** `{original}`")
        
        status = evidence_details['integrity_status']
        if status == "VERIFIED":
            badge_html = f"<span class='f-badge badge-verified'>✓ VERIFIED</span>"
        elif status == "INTEGRITY MISMATCH":
            badge_html = f"<span class='f-badge badge-failed'>✗ INTEGRITY MISMATCH</span>"
        else:
            badge_html = f"<span class='f-badge badge-unverified'>{status}</span>"
            
        st.markdown(f"**Integrity Verification:** {badge_html}", unsafe_allow_html=True)
        
    # Check if hash registry database matches evidence file itself
    hash_match = hashing.lookup_hash(evidence_details['sha256'])
    if hash_match:
        st.subheader("Hash Registry Threat Intelligence Match")
        st.warning(f"**Warning: Evidence image matches threat registry database!**\n\n"
                   f"- **Registered File:** `{hash_match['file_name']}`\n"
                   f"- **Registry Status:** `{hash_match['status']}`\n"
                   f"- **Description:** `{hash_match['description']}`")
    else:
        st.subheader("Threat Registry Lookup")
        st.success("No matches found in threat hash database for the evidence file hash.")

# Tab 2: Carved files
with tab_carver:
    st.subheader("Deleted & Embedded File Carving")
    if not carved_files:
        st.info("No carved files found in database. Please execute analysis.")
    else:
        # Visual breakdown of categories
        df_carved = pd.DataFrame(carved_files)
        
        c_col1, c_col2 = st.columns([1, 2])
        with c_col1:
            st.markdown("#### Carved File Classifications")
            category_counts = df_carved['category'].value_counts().reset_index()
            category_counts.columns = ['Category', 'Count']
            
            pie = alt.Chart(category_counts).mark_arc(innerRadius=40).encode(
                theta=alt.Theta(field="Count", type="quantitative"),
                color=alt.Color(field="Category", type="nominal"),
                tooltip=['Category', 'Count']
            ).properties(height=200)
            st.altair_chart(pie, width="stretch")
            
        with c_col2:
            st.markdown("#### Recovered File Offsets")
            st.dataframe(df_carved[['hex_offset', 'type', 'category', 'confidence', 'recovered_path']], width="stretch")
            
        # Download Carved Files
        st.markdown("#### Exfiltrate Carved Binary Files")
        selected_carve = st.selectbox("Select file to download", df_carved['recovered_path'].tolist())
        if selected_carve:
            full_carved_path = os.path.join(config.BASE_DIR, selected_carve)
            if os.path.exists(full_carved_path):
                with open(full_carved_path, "rb") as bf:
                    file_bytes = bf.read()
                st.download_button(
                    label=f"⬇️ Download {os.path.basename(selected_carve)}",
                    data=file_bytes,
                    file_name=os.path.basename(selected_carve),
                    mime="application/octet-stream"
                )

# Tab 3: IOC & Strings
with tab_strings:
    st.subheader("Indicators of Compromise & Text Classification")
    
    # Toggle filters
    ioc_filter = st.checkbox("⚠️ Show only threat indicators (IOC hits)", value=True)
    
    if ioc_filter:
        if not iocs_found:
            st.info("No threat intelligence IOC matches detected.")
        else:
            df_iocs = pd.DataFrame(iocs_found)
            st.dataframe(df_iocs[['type', 'value', 'threat_indicator']], width="stretch")
    else:
        if not strings_found:
            st.info("No classified strings extracted yet.")
        else:
            df_strings = pd.DataFrame(strings_found)
            category_options = ["All"] + df_strings['category'].unique().tolist()
            selected_cat = st.selectbox("Category Filter", category_options)
            
            search_query = st.text_input("Search Text Keywords")
            
            filtered_df = df_strings
            if selected_cat != "All":
                filtered_df = filtered_df[filtered_df['category'] == selected_cat]
            if search_query:
                filtered_df = filtered_df[filtered_df['value'].str.contains(search_query, case=False)]
                
            st.dataframe(filtered_df[['category', 'value', 'context']], width="stretch")

# Tab 4: System Audits
with tab_audits:
    st.subheader("Web Browser History & Security Audits")
    
    browser_tab, log_tab = st.tabs(["🌐 Web Browser Artifacts", "🐧 Security Log Auditing"])
    
    with browser_tab:
        if not browser_history:
            st.info("No web history (Chrome/Firefox place databases) discovered on image.")
        else:
            df_browser = pd.DataFrame(browser_history)
            st.dataframe(df_browser[['browser', 'type', 'url', 'title', 'timestamp', 'extra_info']], width="stretch")
            
    with log_tab:
        if not log_events:
            st.info("No security log events parsed. Ensure log parser ran.")
        else:
            df_logs = pd.DataFrame(log_events)
            
            # Event type histogram
            log_counts = df_logs['event_type'].value_counts().reset_index()
            log_counts.columns = ['Event Type', 'Count']
            
            log_chart = alt.Chart(log_counts).mark_bar(color='#ff7b72').encode(
                x='Count:Q',
                y=alt.Y('Event Type:N', sort='-x'),
                tooltip=['Event Type', 'Count']
            ).properties(height=120)
            st.altair_chart(log_chart, width="stretch")
            
            st.dataframe(df_logs[['timestamp', 'event_type', 'user', 'details', 'source_log']], width="stretch")

# Tab 5: Timeline
with tab_timeline:
    st.subheader("Chronological Unified Forensic Timeline")
    if not timeline_events:
        st.info("No chronological events compiled. Execute analysis first.")
    else:
        df_time = pd.DataFrame(timeline_events)
        
        # Render a timeline bubble chart
        chart_time = alt.Chart(df_time).mark_circle(size=120).encode(
            x=alt.X('timestamp:T', title='Time of Occurrence'),
            y=alt.Y('source:N', title='Analytical Module Source'),
            color=alt.Color('source:N', legend=None),
            tooltip=['timestamp', 'source', 'artifact', 'action', 'description']
        ).properties(height=250, width=800).interactive()
        
        st.altair_chart(chart_time, width="stretch")
        
        # Render table
        st.dataframe(df_time[['timestamp', 'source', 'artifact', 'action', 'description']], width="stretch")

# Tab 6: Chain of Custody
with tab_custody:
    st.subheader("Evidence Chain of Custody Ledger")
    if not custody_log:
        st.info("No custody records.")
    else:
        df_custody = pd.DataFrame(custody_log)
        st.dataframe(df_custody[['timestamp', 'user', 'action', 'remarks']], width="stretch")

# Tab 7: Report Center
with tab_reports:
    st.subheader("Export Case Forensic Reports")
    
    # Scan reports directory for available report files
    r_json = f"report_{active_case_id}_{active_evidence_id}.json"
    r_html = f"report_{active_case_id}_{active_evidence_id}.html"
    r_pdf = f"report_{active_case_id}_{active_evidence_id}.pdf"
    
    p_json = os.path.join(config.REPORTS_DIR, r_json)
    p_html = os.path.join(config.REPORTS_DIR, r_html)
    p_pdf = os.path.join(config.REPORTS_DIR, r_pdf)
    
    rep_col1, rep_col2, rep_col3 = st.columns(3)
    
    with rep_col1:
        st.markdown("#### JSON Structured Export")
        if os.path.exists(p_json):
            with open(p_json, 'r', encoding='utf-8') as f:
                json_bytes = f.read().encode('utf-8')
            st.download_button("⬇️ Download JSON Report", data=json_bytes, file_name=r_json, mime="application/json")
        else:
            st.error("JSON report file not found. Run analysis first.")
            
    with rep_col2:
        st.markdown("#### CSS/HTML Cyber Report")
        if os.path.exists(p_html):
            with open(p_html, 'r', encoding='utf-8') as f:
                html_bytes = f.read().encode('utf-8')
            st.download_button("⬇️ Download HTML Report", data=html_bytes, file_name=r_html, mime="text/html")
        else:
            st.error("HTML report file not found. Run analysis first.")
            
    with rep_col3:
        st.markdown("#### Letter PDF Official Report")
        if os.path.exists(p_pdf):
            with open(p_pdf, 'rb') as f:
                pdf_bytes = f.read()
            st.download_button("⬇️ Download PDF Report", data=pdf_bytes, file_name=r_pdf, mime="application/pdf")
        else:
            st.error("PDF report file not found. Run analysis first.")
