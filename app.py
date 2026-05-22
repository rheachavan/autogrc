import os, sys
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, session
from werkzeug.utils import secure_filename

sys.path.insert(0, os.path.dirname(__file__))

from database.db_setup import create_tables, get_connection
from database.seed_data import seed
from parsers.nmap_parser import parse_nmap
from parsers.burp_parser import parse_burp
from parsers.manual_parser import parse_manual
from mapper.framework_mapper import enrich_all
from mapper.risk_engine import build_risk_register, get_summary
from reports.pdf_generator import generate_report

app = Flask(__name__)
app.secret_key = "autogrc-secret-2024"

UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
REPORT_FOLDER = os.path.join(os.path.dirname(__file__), "reports_output")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)

latest_risk_register = []
latest_summary = {}
latest_certIn = []
latest_target = ""
latest_source = ""

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/upload", methods=["POST"])
def upload():
    global latest_risk_register, latest_summary, latest_certIn, latest_target, latest_source

    target_name     = request.form.get("target_name", "Unknown Target")
    scan_type       = request.form.get("scan_type", "nmap")
    internet_facing = "internet_facing" in request.form
    findings = []

    if scan_type == "manual":
        vuln_name = request.form.get("manual_vuln", "").strip()
        if not vuln_name:
            flash("Please enter a vulnerability name.", "error")
            return redirect(url_for("index"))
        findings = parse_manual(
            vuln_name   = vuln_name,
            host        = request.form.get("manual_host", "manual-entry"),
            port        = request.form.get("manual_port", "N/A"),
            description = request.form.get("manual_desc", ""),
            cvss_score  = request.form.get("manual_cvss"),
            severity    = request.form.get("manual_severity", "Medium"),
        )
        latest_source = "Manual Entry"
    else:
        if "scan_file" not in request.files or request.files["scan_file"].filename == "":
            flash("Please select a file to upload.", "error")
            return redirect(url_for("index"))
        f = request.files["scan_file"]
        filename = secure_filename(f.filename)
        filepath = os.path.join(UPLOAD_FOLDER, filename)
        f.save(filepath)
        if scan_type == "nmap":
            findings = parse_nmap(filepath)
            latest_source = "Nmap"
        elif scan_type == "burp":
            findings = parse_burp(filepath)
            latest_source = "Burp Suite"

    if not findings:
        flash("No findings in the file. Check the format.", "error")
        return redirect(url_for("index"))
    if findings and "error" in findings[0]:
        flash(f"Parse error: {findings[0]['error']}", "error")
        return redirect(url_for("index"))

    enriched      = enrich_all(findings)
    risk_register = build_risk_register(enriched, is_internet_facing=internet_facing)
    summary, certIn_findings = get_summary(risk_register)

    latest_risk_register = risk_register
    latest_summary       = summary
    latest_certIn        = certIn_findings
    latest_target        = target_name

    return redirect(url_for("results"))

@app.route("/results")
def results():
    if not latest_risk_register:
        flash("No results yet. Upload a scan file first.", "error")
        return redirect(url_for("index"))
    return render_template("results.html",
    risk_register   = latest_risk_register,
    summary         = latest_summary,
    certIn_findings = latest_certIn,
    certIn_count    = len(latest_certIn),
    target_name     = latest_target,
    scan_source     = latest_source,
    total           = len(latest_risk_register),
    date            = datetime.now().strftime("%d %B %Y"),
)

@app.route("/download_report")
def download_report():
    if not latest_risk_register:
        flash("No results to generate a report from.", "error")
        return redirect(url_for("index"))
    filename    = f"AutoGRC_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    output_path = os.path.join(REPORT_FOLDER, filename)
    generate_report(latest_risk_register, latest_summary, latest_certIn, latest_target, output_path)
    return send_file(output_path, as_attachment=True, download_name=filename)

if __name__ == "__main__":
    print("="*50)
    print("  AutoGRC — Starting up...")
    print("="*50)
    create_tables()
    seed()
    print("  Open your browser: http://localhost:5000")
    print("="*50)
    app.run(debug=True, port=5000)