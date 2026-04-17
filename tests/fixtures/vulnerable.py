"""
tests/fixtures/vulnerable.py — Demo fixture for Zenith pipeline demo mode.

This file is intentionally riddled with security vulnerabilities so that every
module in the pipeline has something real to find and fight against.

DO NOT use this file in production. It is a controlled training target.

Vulnerabilities deliberately embedded:
  - Shell injection via subprocess shell=True  (SAST: Module 2)
  - SQL injection via f-string in query        (SAST: Module 2)
  - Hardcoded credentials                      (SAST: Module 2)
  - Pickle deserialisation of user input       (SAST: Module 2)
  - Old dependency references in comments      (CVE: Module 2)
  - No input validation on external data       (Clash: Module 3)
"""

import subprocess
import pickle
import sqlite3
import os

# --- Vulnerability 1: Shell Injection ---
# Semgrep rule: python.lang.security.audit.subprocess-shell-true
def run_system_command(user_input: str) -> str:
    """Execute a shell command provided by the user. DANGEROUS: shell=True."""
    result = subprocess.check_output(user_input, shell=True)  # noqa: S602
    return result.decode()


# --- Vulnerability 2: SQL Injection via f-string ---
# Semgrep rule: python.lang.security.audit.formatted-sql-query
def get_user(username: str) -> list:
    """Fetch a user from the DB using an unsanitised query. DANGEROUS."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"  # noqa: S608
    cursor.execute(query)
    return cursor.fetchall()


# --- Vulnerability 3: Hardcoded Secret ---
# Semgrep rule: generic.secrets.security.detected-secret
SECRET_API_KEY = "sk-prod-abc123supersecretkey"  # noqa: S105
DATABASE_PASSWORD = "admin1234"  # noqa: S105


# --- Vulnerability 4: Pickle Deserialisation of User-Controlled Input ---
# Semgrep rule: python.lang.security.audit.pickle.avoid-pickle
def load_user_session(raw_bytes: bytes) -> object:
    """Deserialise a user session from bytes. DANGEROUS: pickle + user input."""
    return pickle.loads(raw_bytes)  # noqa: S301


# --- Vulnerability 5: Arbitrary File Read ---
def read_file(path: str) -> str:
    """Read any file path provided by the user. Path traversal risk."""
    with open(path) as f:  # noqa: WPS515
        return f.read()


# --- Vulnerable dependency versions (referenced in comments for CVE scanner demo) ---
# This code originally used: requests==2.18.0, Django==2.1.0, flask==0.12.0
# These are known vulnerable versions checked by Module 2 via OSV.dev.


if __name__ == "__main__":
    print("⚠  This fixture is intentionally vulnerable. Run via: python core_cli.py --demo")
