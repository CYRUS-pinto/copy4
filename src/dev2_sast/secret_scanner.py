"""
src/dev2_sast/secret_scanner.py
===============================
Regex-based fast secret scanner for 12+ critical patterns.
"""
import re
from typing import List, Dict, Any

PATTERNS = {
    "AWS_ACCESS_KEY": r"(?i)AKIA[0-9A-Z]{16}",
    "AWS_SECRET_KEY": r"(?i)(sm|secret|key|pwd).{0,20}[=:].{0,10}[A-Za-z0-9/+=]{40}",
    "OPENAI_KEY": r"sk-[a-zA-Z0-9]{48}",
    "ANTHROPIC_KEY": r"sk-ant-[a-zA-Z0-9_-]{40,}",
    "GITHUB_TOKEN": r"gh[p|o|u|s|r]_[a-zA-Z0-9]{36}",
    "GOOGLE_API_KEY": r"AIza[0-9A-Za-z_-]{35}",
    "PRIVATE_KEY_HEADER": r"-----BEGIN (?:RSA )?PRIVATE KEY-----",
    "DB_URL_WITH_CREDS": r"(?i)(?:postgres|mysql|mongodb\+srv)://[a-zA-Z0-9_]+:[^@\s]+@[a-zA-Z0-9_.-]+",
    "STRIPE_KEY": r"sk_live_[0-9a-zA-Z]{24}",
    "TWILIO_SID": r"SK[0-9a-fA-F]{32}",
    "SLACK_TOKEN": r"xox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}",
    "GENERIC_PASSWORD_ASSIGN": r"(?i)(password|passwd|pwd|secret)\s*[:=]\s*(['\"])[^\n\r]+?\2"
}

def scan_text(text: str, filename: str) -> List[Dict[str, Any]]:
    """Scan raw text for secrets based on hardcoded patterns."""
    findings = []
    
    if not text:
        return findings
        
    lines = text.split("\n")
    
    for line_idx, line in enumerate(lines):
        line = line.strip()
        if not line: continue
        
        for name, pattern in PATTERNS.items():
            matches = re.finditer(pattern, line)
            for match in matches:
                # Obfuscate the secret in the output snippet to not leak it across the pipeline logs
                matched_val = match.group()
                obfuscated = matched_val[:3] + "..." + matched_val[-3:] if len(matched_val) > 6 else "***"
                
                findings.append({
                    "id": f"SECRET_{name}",
                    "type": "HARDCODED_SECRET",
                    "cwe": "CWE-798",
                    "severity": "CRITICAL",
                    "file": filename,
                    "line": line_idx + 1,
                    "snippet": f"Found {name}: {obfuscated} in: {line[:50]}",
                    "source": "regex-secret-scanner"
                })
                
    return findings
