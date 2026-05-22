def parse_manual(vuln_name, host, port, description, cvss_score, severity):
    """
    Accepts a manually entered finding and returns it in standard format.
    Use this when you found something during manual testing that tools didn't catch.
    """
    return [{
        "source": "manual",
        "host": host or "unknown",
        "hostname": host or "unknown",
        "port": str(port) if port else "N/A",
        "protocol": "tcp",
        "service": "manual",
        "service_version": "",
        "vuln_name": vuln_name,
        "description": description or "",
        "cvss_score": float(cvss_score) if cvss_score else None,
        "severity": severity or None,
    }]