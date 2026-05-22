import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from database.db_setup import get_connection

def calculate_risk(finding, is_internet_facing=True):
    cvss = float(finding.get("cvss_score") or 5.0)
    multiplier = 1.0
    if is_internet_facing:
        multiplier += 0.2
    if finding.get("certIn_trigger"):
        multiplier += 0.1
    risk_score = min(round(cvss * multiplier, 1), 10.0)
    if risk_score >= 9.0:
        risk_level = "Critical"
    elif risk_score >= 7.0:
        risk_level = "High"
    elif risk_score >= 4.0:
        risk_level = "Medium"
    else:
        risk_level = "Low"
    finding["risk_score"] = risk_score
    finding["risk_level"] = risk_level
    finding["is_internet_facing"] = is_internet_facing
    return finding

def build_risk_register(findings, is_internet_facing=True):
    scored = [calculate_risk(dict(f), is_internet_facing) for f in findings]
    scored.sort(key=lambda x: x["risk_score"], reverse=True)
    for i, f in enumerate(scored):
        f["priority"] = i + 1
    return scored

def get_summary(risk_register):
    summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    certIn_findings = []
    for f in risk_register:
        level = f.get("risk_level", "Medium")
        if level in summary:
            summary[level] += 1
        if f.get("certIn_trigger"):
            certIn_findings.append(f.get("vuln_name", "Unknown"))
    return summary, certIn_findings