import xml.etree.ElementTree as ET

def parse_burp(filepath):
    """
    Reads a Burp Suite XML export file.
    Burp Suite is a web vulnerability scanner — it finds things like SQLi, XSS, etc.
    This function reads its output file and gives us the same format as the Nmap parser.
    """
    findings = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
    except Exception as e:
        print(f"Error reading Burp file: {e}")
        return findings

    # Burp XML has <issue> tags — one per vulnerability found
    issues = root.findall(".//issue")
    if not issues:
        # Try alternate structure
        issues = root.findall("issue")

    for issue in issues:
        def get_text(tag):
            el = issue.find(tag)
            return el.text.strip() if el is not None and el.text else "Unknown"

        vuln_name_raw = get_text("name")
        host = get_text("host")
        path = get_text("path")
        severity = get_text("severity")
        description = get_text("issueDetail") or get_text("issueBackground") or f"{vuln_name_raw} found at {path}"

        # Map Burp severity to CVSS score
        severity_to_cvss = {
            "High":          8.5,
            "Medium":        6.0,
            "Low":           3.5,
            "Information":   1.0,
            "False positive":0.0,
        }
        cvss_score = severity_to_cvss.get(severity, 5.0)

        # Map Burp vuln name to our database vuln name
        vuln_name = map_burp_vuln(vuln_name_raw)

        findings.append({
            "source": "burp",
            "host": host,
            "port": "443/80",
            "protocol": "http",
            "service": "web application",
            "service_version": "",
            "vuln_name": vuln_name,
            "description": description[:300],  # Trim very long descriptions
            "cvss_score": cvss_score,
            "cvss_severity": severity,
        })

    print(f"Burp parser found {len(findings)} issues.")
    return findings


def map_burp_vuln(burp_name):
    """
    Burp Suite uses its own vulnerability names.
    This translates them to our database names.
    Example: 'SQL injection' in Burp becomes 'SQL Injection' in our system.
    """
    burp_name_lower = burp_name.lower()
    mapping = {
        "sql injection":                        "SQL Injection",
        "cross-site scripting":                 "Cross-Site Scripting (XSS)",
        "xss":                                  "Cross-Site Scripting (XSS)",
        "reflected cross-site scripting":       "Cross-Site Scripting (XSS)",
        "stored cross-site scripting":          "Cross-Site Scripting (XSS)",
        "path traversal":                       "Directory Traversal",
        "file path traversal":                  "Directory Traversal",
        "os command injection":                 "Command Injection",
        "xml external entity injection":        "XML External Entity (XXE)",
        "server-side request forgery":          "Server-Side Request Forgery (SSRF)",
        "csrf":                                 "CSRF (Cross-Site Request Forgery)",
        "cross-site request forgery":           "CSRF (Cross-Site Request Forgery)",
        "clickjacking":                         "Clickjacking",
        "ssl":                                  "Weak TLS Configuration",
        "tls":                                  "Weak TLS Configuration",
        "strict transport security":            "Missing HTTP Security Headers",
        "content security policy":              "Missing HTTP Security Headers",
        "x-frame-options":                      "Clickjacking",
        "file upload":                          "Unrestricted File Upload",
        "authentication":                       "Broken Authentication",
        "access control":                       "Broken Access Control",
        "information disclosure":               "Information Disclosure via Error Messages",
        "error message":                        "Information Disclosure via Error Messages",
        "password":                             "Broken Authentication",
        "session":                              "Broken Authentication",
    }
    for key, value in mapping.items():
        if key in burp_name_lower:
            return value
    return burp_name  # Return original if no match


def parse_manual(data):
    """
    Accepts manual input as a dictionary.
    Used when the user types in a finding directly through the web form.
    """
    return [{
        "source": "manual",
        "host": data.get("host", "Unknown"),
        "port": data.get("port", "N/A"),
        "protocol": "N/A",
        "service": data.get("service", "N/A"),
        "service_version": "",
        "vuln_name": data.get("vuln_name", "Unknown"),
        "description": data.get("description", ""),
        "cvss_score": float(data.get("cvss_score", 5.0)),
        "cvss_severity": data.get("severity", "Medium"),
    }]