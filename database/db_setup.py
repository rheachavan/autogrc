import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "autogrc.db")

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def create_tables():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vuln_name TEXT NOT NULL UNIQUE,
            description TEXT,
            cvss_score REAL,
            severity TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS framework_mappings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vuln_name TEXT NOT NULL,
            owasp_category TEXT,
            mitre_technique TEXT,
            mitre_tactic TEXT,
            iso_control TEXT,
            nist_function TEXT,
            itact_section TEXT,
            certIn_trigger INTEGER DEFAULT 0,
            recommended_fix TEXT,
            FOREIGN KEY (vuln_name) REFERENCES vulnerabilities(vuln_name)
        )
    """)
    conn.commit()
    conn.close()

if __name__ == "__main__":
    create_tables()
    print("Database tables created.")