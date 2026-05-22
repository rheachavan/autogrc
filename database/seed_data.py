import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from database.db_setup import get_connection, create_tables

VULNS = [
    ("SQL Injection", "Attacker inserts malicious SQL into input fields to manipulate the database.", 9.8, "Critical"),
    ("Cross-Site Scripting (XSS)", "Malicious scripts injected into web pages viewed by other users.", 7.2, "High"),
    ("Command Injection", "Attacker executes arbitrary OS commands on the server.", 9.8, "Critical"),
    ("Broken Authentication", "Weak login mechanisms allow attackers to compromise passwords or session tokens.", 8.1, "High"),
    ("Sensitive Data Exposure", "Application exposes sensitive data like passwords or credit card numbers.", 7.5, "High"),
    ("XML External Entity (XXE)", "Attacker uses XML input to read server files or perform SSRF.", 7.5, "High"),
    ("Broken Access Control", "Users can act outside their intended permissions.", 8.8, "High"),
    ("Security Misconfiguration", "Default configs, unnecessary features enabled, open cloud storage.", 6.5, "Medium"),
    ("Insecure Deserialization", "Untrusted data used to abuse application logic or execute code.", 8.1, "High"),
    ("Using Components with Known Vulnerabilities", "Outdated libraries with known CVEs in use.", 7.5, "High"),
    ("Insufficient Logging and Monitoring", "Breaches go undetected due to lack of logging.", 4.3, "Medium"),
    ("Server-Side Request Forgery (SSRF)", "Attacker forces server to make requests to internal resources.", 8.6, "High"),
    ("Open Redirect", "Application redirects users to attacker-controlled external URLs.", 6.1, "Medium"),
    ("CSRF (Cross-Site Request Forgery)", "Forces logged-in users to submit malicious requests.", 6.5, "Medium"),
    ("Directory Traversal", "Attacker reads files outside the web root using ../ sequences.", 7.5, "High"),
    ("Insecure Direct Object Reference (IDOR)", "Attacker accesses other users data by changing object IDs.", 6.5, "Medium"),
    ("FTP Anonymous Login Allowed", "FTP server allows login without credentials, exposing files.", 7.5, "High"),
    ("SSH Default Credentials", "SSH service accessible with default or weak credentials.", 9.8, "Critical"),
    ("Telnet Enabled", "Unencrypted remote access protocol active on the network.", 7.5, "High"),
    ("SMB Null Session", "SMB share accessible without authentication, exposing files.", 7.5, "High"),
    ("RDP Exposed to Internet", "Remote Desktop Protocol exposed publicly, brute-force risk.", 8.8, "High"),
    ("Outdated SSL/TLS Version", "TLS 1.0 or 1.1 in use, vulnerable to known attacks.", 5.9, "Medium"),
    ("Self-Signed Certificate", "No trusted CA certificate, enabling MITM attacks.", 5.4, "Medium"),
    ("HTTP Instead of HTTPS", "Application transmits data over unencrypted HTTP.", 5.9, "Medium"),
    ("Weak Password Policy", "Application allows short or simple passwords.", 6.5, "Medium"),
    ("Password Stored in Plaintext", "Passwords stored without hashing in the database.", 9.1, "Critical"),
    ("Default Admin Credentials", "Admin panel accessible with default username/password.", 9.8, "Critical"),
    ("Exposed Admin Panel", "Admin interface accessible from the internet without IP restriction.", 7.2, "High"),
    ("Missing HTTP Security Headers", "Security headers like CSP, HSTS, X-Frame-Options absent.", 5.3, "Medium"),
    ("Clickjacking Vulnerability", "Page can be embedded in iframe for UI redirection attacks.", 4.3, "Medium"),
    ("Information Disclosure via Error Pages", "Detailed error messages expose stack traces or DB info.", 5.3, "Medium"),
    ("Unencrypted Backup Files Exposed", "Backup files accessible on web server.", 8.1, "High"),
    ("Log4Shell (CVE-2021-44228)", "Remote code execution via Log4j JNDI injection.", 10.0, "Critical"),
    ("Heartbleed (CVE-2014-0160)", "OpenSSL bug leaks server memory including private keys.", 7.5, "High"),
    ("EternalBlue (MS17-010)", "SMB exploit used by WannaCry ransomware for RCE.", 9.8, "Critical"),
    ("ShellShock (CVE-2014-6271)", "Bash environment variable injection leads to RCE.", 9.8, "Critical"),
    ("ProFTPD mod_copy Exploit", "Unauthenticated file copy via SITE CPFR/CPTO commands.", 7.5, "High"),
    ("Insecure File Upload", "Application allows upload of executable files.", 8.8, "High"),
    ("JWT None Algorithm Attack", "Server accepts JWT tokens signed with none algorithm.", 9.1, "Critical"),
    ("LDAP Injection", "Malicious LDAP queries bypass authentication or extract data.", 7.5, "High"),
    ("NoSQL Injection", "Attacker manipulates NoSQL queries.", 8.1, "High"),
    ("Mass Assignment Vulnerability", "Attacker modifies protected object properties via API.", 7.5, "High"),
    ("GraphQL Introspection Enabled", "API schema fully exposed, aiding attacker reconnaissance.", 5.3, "Medium"),
    ("Subdomain Takeover", "Dangling DNS records allow attacker to claim subdomain.", 8.1, "High"),
    ("DNS Zone Transfer Allowed", "Full DNS records exposed via AXFR request.", 7.5, "High"),
    ("SNMP Default Community String", "SNMP accessible with public or private community strings.", 7.5, "High"),
    ("Redis Exposed Without Auth", "Redis database accessible from internet without password.", 9.8, "Critical"),
    ("MongoDB No Auth Required", "MongoDB instance accessible without credentials.", 9.8, "Critical"),
    ("Elasticsearch Publicly Exposed", "Elasticsearch index exposed with no authentication.", 9.8, "Critical"),
    ("Unrestricted API Rate Limiting", "API has no rate limiting, enabling brute force or DoS.", 5.3, "Medium"),
]

MAPS = {
    "SQL Injection":                         ("A03:2021 - Injection","T1190","Initial Access","A.14.2.5","Protect","Section 43A, 66",1,"Use parameterized queries. Never concatenate user input into SQL."),
    "Cross-Site Scripting (XSS)":            ("A03:2021 - Injection","T1059.007","Execution","A.14.1.2","Protect","Section 43",0,"Encode all output. Implement Content Security Policy header."),
    "Command Injection":                     ("A03:2021 - Injection","T1059","Execution","A.14.2.5","Protect","Section 43, 66",1,"Never pass user input to shell commands. Use safe APIs."),
    "Broken Authentication":                 ("A07:2021 - Auth Failures","T1110","Credential Access","A.9.4.2","Protect","Section 43, 72A",1,"Enforce MFA. Use secure session management. Implement account lockout."),
    "Sensitive Data Exposure":               ("A02:2021 - Cryptographic Failures","T1552","Credential Access","A.10.1.1","Protect","Section 43A, 72A",1,"Encrypt all sensitive data at rest and in transit. Use TLS 1.2+."),
    "XML External Entity (XXE)":             ("A05:2021 - Security Misconfiguration","T1190","Initial Access","A.14.2.5","Protect","Section 43",0,"Disable XML external entity processing in all XML parsers."),
    "Broken Access Control":                 ("A01:2021 - Broken Access Control","T1078","Defense Evasion","A.9.1.2","Protect","Section 43, 66C",1,"Implement least privilege. Deny by default. Log access control failures."),
    "Security Misconfiguration":             ("A05:2021 - Security Misconfiguration","T1592","Reconnaissance","A.12.1.1","Identify","Section 43",0,"Harden all configurations. Remove default accounts. Disable unnecessary features."),
    "Insecure Deserialization":              ("A08:2021 - Software Integrity Failures","T1059","Execution","A.14.2.5","Protect","Section 43",0,"Never deserialize untrusted data. Use integrity checks and signing."),
    "Using Components with Known Vulnerabilities": ("A06:2021 - Vulnerable Components","T1195","Initial Access","A.12.6.1","Protect","Section 43",0,"Maintain software inventory. Patch regularly. Use dependency scanners."),
    "Insufficient Logging and Monitoring":   ("A09:2021 - Logging Failures","T1562.006","Defense Evasion","A.12.4.1","Detect","CERT-In 2022 Clause 4",1,"Enable audit logging. Set up SIEM alerts. Retain logs for 180 days."),
    "Server-Side Request Forgery (SSRF)":    ("A10:2021 - SSRF","T1090","Command and Control","A.13.1.3","Protect","Section 43",0,"Validate all URLs. Block internal IP ranges in outbound requests."),
    "Open Redirect":                         ("A01:2021 - Broken Access Control","T1192","Initial Access","A.14.1.2","Protect","Section 43",0,"Validate redirect URLs against an allowlist of trusted domains."),
    "CSRF (Cross-Site Request Forgery)":     ("A01:2021 - Broken Access Control","T1185","Collection","A.14.2.5","Protect","Section 43",0,"Implement CSRF tokens on all state-changing requests."),
    "Directory Traversal":                   ("A01:2021 - Broken Access Control","T1083","Discovery","A.9.4.1","Protect","Section 43",0,"Validate file paths. Use a whitelist of allowed directories."),
    "Insecure Direct Object Reference (IDOR)": ("A01:2021 - Broken Access Control","T1078","Defense Evasion","A.9.1.2","Protect","Section 43, 66C",1,"Implement object-level authorization. Use UUIDs not sequential IDs."),
    "FTP Anonymous Login Allowed":           ("A05:2021 - Security Misconfiguration","T1078.001","Defense Evasion","A.9.2.3","Protect","Section 43",0,"Disable anonymous FTP. Migrate to SFTP with key-based auth."),
    "SSH Default Credentials":               ("A07:2021 - Auth Failures","T1110.001","Credential Access","A.9.4.2","Protect","Section 43, 66C",1,"Change default credentials immediately. Enforce key-based SSH auth."),
    "Telnet Enabled":                        ("A05:2021 - Security Misconfiguration","T1021","Lateral Movement","A.13.1.1","Protect","Section 43",0,"Disable Telnet. Replace with SSH for all remote access."),
    "SMB Null Session":                      ("A05:2021 - Security Misconfiguration","T1021.002","Lateral Movement","A.13.1.1","Protect","Section 43",0,"Disable SMB null sessions. Restrict SMB to internal networks only."),
    "RDP Exposed to Internet":               ("A05:2021 - Security Misconfiguration","T1021.001","Lateral Movement","A.13.1.3","Protect","Section 43, 66",1,"Move RDP behind VPN. Enable NLA. Use strong passwords plus MFA."),
    "Outdated SSL/TLS Version":              ("A02:2021 - Cryptographic Failures","T1557","Collection","A.10.1.1","Protect","Section 43A",1,"Disable TLS 1.0 and 1.1. Enforce TLS 1.2 minimum, TLS 1.3 preferred."),
    "Self-Signed Certificate":               ("A02:2021 - Cryptographic Failures","T1557","Collection","A.10.1.2","Protect","Section 43A",0,"Replace with a certificate from a trusted CA such as Let's Encrypt."),
    "HTTP Instead of HTTPS":                 ("A02:2021 - Cryptographic Failures","T1557","Collection","A.10.1.1","Protect","Section 43A",1,"Enforce HTTPS site-wide. Implement HSTS. Redirect all HTTP to HTTPS."),
    "Weak Password Policy":                  ("A07:2021 - Auth Failures","T1110","Credential Access","A.9.3.1","Protect","Section 43",0,"Enforce minimum 12 characters, complexity, breached password checks."),
    "Password Stored in Plaintext":          ("A02:2021 - Cryptographic Failures","T1552","Credential Access","A.10.1.1","Protect","Section 43A, 72A",1,"Hash passwords with bcrypt or Argon2. Never store plaintext passwords."),
    "Default Admin Credentials":             ("A07:2021 - Auth Failures","T1078.001","Defense Evasion","A.9.2.3","Protect","Section 43, 66C",1,"Change all default credentials on first deployment."),
    "Exposed Admin Panel":                   ("A01:2021 - Broken Access Control","T1190","Initial Access","A.9.1.2","Protect","Section 43",0,"Restrict admin panel to internal IPs or VPN only. Add MFA."),
    "Missing HTTP Security Headers":         ("A05:2021 - Security Misconfiguration","T1185","Collection","A.14.1.2","Protect","Section 43",0,"Add CSP, HSTS, X-Frame-Options, X-Content-Type-Options headers."),
    "Clickjacking Vulnerability":            ("A05:2021 - Security Misconfiguration","T1185","Collection","A.14.1.2","Protect","Section 43",0,"Set X-Frame-Options DENY or use CSP frame-ancestors directive."),
    "Information Disclosure via Error Pages": ("A05:2021 - Security Misconfiguration","T1592","Reconnaissance","A.12.1.1","Identify","Section 43",0,"Configure custom error pages. Disable debug mode in production."),
    "Unencrypted Backup Files Exposed":      ("A02:2021 - Cryptographic Failures","T1552","Credential Access","A.12.3.1","Protect","Section 43A, 72A",1,"Remove backup files from web root. Encrypt backups. Restrict access."),
    "Log4Shell (CVE-2021-44228)":            ("A06:2021 - Vulnerable Components","T1190","Initial Access","A.12.6.1","Protect","Section 43, 66",1,"Update Log4j to 2.17.1+. Set log4j2.formatMsgNoLookups=true immediately."),
    "Heartbleed (CVE-2014-0160)":            ("A06:2021 - Vulnerable Components","T1557","Collection","A.12.6.1","Protect","Section 43A",1,"Update OpenSSL immediately. Revoke and reissue all TLS certificates."),
    "EternalBlue (MS17-010)":                ("A06:2021 - Vulnerable Components","T1210","Lateral Movement","A.12.6.1","Protect","Section 43, 66",1,"Apply MS17-010 patch. Disable SMBv1. Block port 445 at perimeter."),
    "ShellShock (CVE-2014-6271)":            ("A06:2021 - Vulnerable Components","T1059.004","Execution","A.12.6.1","Protect","Section 43, 66",1,"Update Bash to patched version. Audit all CGI scripts using Bash."),
    "ProFTPD mod_copy Exploit":              ("A06:2021 - Vulnerable Components","T1190","Initial Access","A.12.6.1","Protect","Section 43",0,"Update ProFTPD. Disable mod_copy module if not needed."),
    "Insecure File Upload":                  ("A04:2021 - Insecure Design","T1105","Command and Control","A.14.2.5","Protect","Section 43, 66",1,"Validate file type by content. Store uploads outside web root. Scan for malware."),
    "JWT None Algorithm Attack":             ("A02:2021 - Cryptographic Failures","T1078","Defense Evasion","A.9.4.2","Protect","Section 43, 66C",1,"Reject JWTs with none algorithm. Explicitly specify allowed algorithms."),
    "LDAP Injection":                        ("A03:2021 - Injection","T1190","Initial Access","A.14.2.5","Protect","Section 43",0,"Sanitize all LDAP inputs. Use parameterized LDAP queries."),
    "NoSQL Injection":                       ("A03:2021 - Injection","T1190","Initial Access","A.14.2.5","Protect","Section 43",0,"Validate and sanitize all query inputs. Use ODM libraries with built-in protection."),
    "Mass Assignment Vulnerability":         ("A04:2021 - Insecure Design","T1078","Defense Evasion","A.9.1.2","Protect","Section 43",0,"Use explicit allowlists for object properties. Never bind raw request body to model."),
    "GraphQL Introspection Enabled":         ("A05:2021 - Security Misconfiguration","T1592","Reconnaissance","A.12.1.1","Identify","Section 43",0,"Disable GraphQL introspection in production environments."),
    "Subdomain Takeover":                    ("A05:2021 - Security Misconfiguration","T1584","Resource Development","A.13.1.1","Protect","Section 43",0,"Audit all DNS records. Remove dangling CNAME entries."),
    "DNS Zone Transfer Allowed":             ("A05:2021 - Security Misconfiguration","T1590","Reconnaissance","A.13.1.1","Identify","Section 43",0,"Restrict DNS zone transfers to authorized secondary servers only."),
    "SNMP Default Community String":         ("A07:2021 - Auth Failures","T1602","Collection","A.9.2.3","Protect","Section 43",0,"Change default SNMP strings. Upgrade to SNMPv3 with authentication."),
    "Redis Exposed Without Auth":            ("A05:2021 - Security Misconfiguration","T1190","Initial Access","A.9.4.2","Protect","Section 43A, 72A",1,"Enable Redis AUTH. Bind Redis to localhost only. Use firewall rules."),
    "MongoDB No Auth Required":              ("A05:2021 - Security Misconfiguration","T1190","Initial Access","A.9.4.2","Protect","Section 43A, 72A",1,"Enable MongoDB authentication. Bind to localhost. Use role-based access control."),
    "Elasticsearch Publicly Exposed":        ("A05:2021 - Security Misconfiguration","T1190","Initial Access","A.9.4.2","Protect","Section 43A, 72A",1,"Enable Elasticsearch security. Bind to localhost. Add authentication."),
    "Unrestricted API Rate Limiting":        ("A04:2021 - Insecure Design","T1110","Credential Access","A.13.1.1","Protect","Section 43",0,"Implement rate limiting per IP and per user. Return 429 on exceeded limits."),
}

def seed():
    create_tables()
    conn = get_connection()
    c = conn.cursor()
    for v in VULNS:
        c.execute("INSERT OR IGNORE INTO vulnerabilities (vuln_name,description,cvss_score,severity) VALUES (?,?,?,?)", v)
    for vuln_name, m in MAPS.items():
        owasp,mitre,tactic,iso,nist,itact,certIn,fix = m
        c.execute("""INSERT OR IGNORE INTO framework_mappings
            (vuln_name,owasp_category,mitre_technique,mitre_tactic,iso_control,nist_function,itact_section,certIn_trigger,recommended_fix)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (vuln_name,owasp,mitre,tactic,iso,nist,itact,certIn,fix))
    conn.commit()
    conn.close()
    print(f"Seeded {len(VULNS)} vulnerabilities and {len(MAPS)} mappings.")

if __name__ == "__main__":
    seed()