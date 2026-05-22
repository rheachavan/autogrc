import xml.etree.ElementTree as ET

def parse_nmap(filepath):
    """
    Reads an Nmap XML file and pulls out every open port.
    Returns a list of findings — one finding per open port found.
    Think of it like reading a report and copying out the important lines.
    """
    findings = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
    except Exception as e:
        print(f"Error reading Nmap file: {e}")
        return findings

    for host in root.findall("host"):
        # Get the IP address of this host
        ip = "Unknown"
        address = host.find("address")
        if address is not None:
            ip = address.get("addr", "Unknown")

        # Look at every port on this host
        ports = host.find("ports")
        if ports is None:
            continue

        for port in ports.findall("port"):
            state = port.find("state")
            # Only care about ports that are OPEN
            if state is None or state.get("state") != "open":
                continue

            port_num = port.get("portid", "Unknown")
            protocol = port.get("protocol", "tcp")

            service = port.find("service")
            service_name = "Unknown"
            service_version = ""
            if service is not None:
                service_name = service.get("name", "Unknown")
                product = service.get("product", "")
                version = service.get("version", "")
                service_version = f"{product} {version}".strip()

            # Map common ports to known vulnerability names in our database
            vuln_name = map_port_to_vuln(port_num, service_name)

            findings.append({
                "source": "nmap",
                "host": ip,
                "port": port_num,
                "protocol": protocol,
                "service": service_name,
                "service_version": service_version,
                "vuln_name": vuln_name,
                "description": f"Open {service_name} port {port_num} detected on {ip}. Service: {service_version}",
                "cvss_score": None,  # Will be filled by database lookup
                "cvss_severity": None,
            })

    print(f"Nmap parser found {len(findings)} open ports.")
    return findings


def map_port_to_vuln(port_num, service_name):
    """
    Converts a port number into a vulnerability name that matches our database.
    Like a translation dictionary: port 22 = 'Open SSH Port (Port 22)'
    """
    port_map = {
        "21":    "FTP Service Exposed (Port 21)",
        "22":    "Open SSH Port (Port 22)",
        "23":    "Open Telnet Port (Port 23)",
        "445":   "SMB Service Exposed (Port 445)",
        "9200":  "Open Elasticsearch (Port 9200)",
        "27017": "MongoDB Exposed Without Auth (Port 27017)",
        "3306":  "MySQL Exposed (Port 3306)",
        "5432":  "PostgreSQL Exposed (Port 5432)",
        "6379":  "Redis Exposed Without Auth (Port 6379)",
        "8080":  "Security Misconfiguration",
        "8443":  "Weak TLS Configuration",
        "443":   "Weak TLS Configuration",
        "80":    "Missing HTTP Security Headers",
    }
    # Check port number first, then service name
    if str(port_num) in port_map:
        return port_map[str(port_num)]
    # Fallback: use service name
    service_map = {
        "ftp":         "FTP Service Exposed (Port 21)",
        "ssh":         "Open SSH Port (Port 22)",
        "telnet":      "Open Telnet Port (Port 23)",
        "microsoft-ds":"SMB Service Exposed (Port 445)",
        "http":        "Missing HTTP Security Headers",
        "https":       "Weak TLS Configuration",
    }
    return service_map.get(service_name.lower(), "Security Misconfiguration")