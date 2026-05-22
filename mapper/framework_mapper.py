import sqlite3
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from database.db_setup import get_connection

def enrich_finding(finding):
    """
    Takes a raw finding and adds framework mappings + CVSS from the database.
    If we don't recognise the vulnerability, we mark it as unmapped.
    """
    conn = get_connection()
    cursor = conn.cursor()

    vuln_name = finding.get("vuln_name", "")

    # Get vulnerability details
    cursor.execute("SELECT * FROM vulnerabilities WHERE vuln_name = ?", (vuln_name,))
    vuln_row = cursor.fetchone()

    # Get framework mappings
    cursor.execute("SELECT * FROM framework_mappings WHERE vuln_name = ?", (vuln_name,))
    map_row = cursor.fetchone()

    conn.close()

    enriched = dict(finding)

    if vuln_row:
        enriched["cvss_score"] = enriched.get("cvss_score") or vuln_row["cvss_score"]
        enriched["severity"] = enriched.get("severity") or vuln_row["severity"]
        enriched["vuln_description"] = vuln_row["description"]
    else:
        enriched["cvss_score"] = enriched.get("cvss_score") or 5.0
        enriched["severity"] = enriched.get("severity") or "Medium"
        enriched["vuln_description"] = finding.get("description", "No description available.")

    if map_row:
        enriched["owasp_category"] = map_row["owasp_category"] or "Unmapped"
        enriched["mitre_technique"] = map_row["mitre_technique"] or "Unmapped"
        enriched["mitre_tactic"] = map_row["mitre_tactic"] or "Unmapped"
        enriched["iso_control"] = map_row["iso_control"] or "Unmapped"
        enriched["nist_function"] = map_row["nist_function"] or "Unmapped"
        enriched["itact_section"] = map_row["itact_section"] or "N/A"
        enriched["certIn_trigger"] = bool(map_row["certIn_trigger"])
        enriched["recommended_fix"] = map_row["recommended_fix"] or "Review and remediate based on best practices."
    else:
        enriched["owasp_category"] = "Review Required"
        enriched["mitre_technique"] = "Review Required"
        enriched["mitre_tactic"] = "Review Required"
        enriched["iso_control"] = "Review Required"
        enriched["nist_function"] = "Review Required"
        enriched["itact_section"] = "Review Required"
        enriched["certIn_trigger"] = False
        enriched["recommended_fix"] = "Manual review required. Consult security team."

    return enriched

def enrich_all(findings):
    return [enrich_finding(f) for f in findings]