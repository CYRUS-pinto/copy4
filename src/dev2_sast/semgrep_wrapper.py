"""
src/dev2_sast/semgrep_wrapper.py
================================
Subprocess wrapper for Semgrep CLI.
"""
import subprocess
import json
import shutil
from typing import List, Dict, Any

def run_semgrep(target_dir: str) -> List[Dict[str, Any]]:
    """
    Executes semgrep on the target directory/file.
    Returns parsed findings or mock data on failure/missing installation.
    Never raises exceptions.
    """
    findings = []
    try:
        # Check if semgrep is installed
        semgrep_path = shutil.which("semgrep")
        if not semgrep_path:
            raise FileNotFoundError("semgrep not installed")
            
        # Run semgrep with json output
        cmd = [semgrep_path, "--config=auto", target_dir, "--json"]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        
        # Semgrep returns 0 on success, or 1 if it finds issues (which is normal)
        try:
            output = json.loads(result.stdout)
            semgrep_results = output.get("results", [])
            for res in semgrep_results:
                findings.append({
                    "id": res.get("check_id"),
                    "type": "SEMGREP_FINDING",
                    "cwe": res.get("extra", {}).get("metadata", {}).get("cwe", ["Unknown"])[0],
                    "severity": res.get("extra", {}).get("severity", "MEDIUM").upper(),
                    "file": res.get("path"),
                    "line": res.get("start", {}).get("line"),
                    "snippet": res.get("extra", {}).get("lines", "").strip(),
                    "source": "semgrep"
                })
        except json.JSONDecodeError:
            raise ValueError(f"Failed to parse Semgrep JSON output: {result.stdout[:100]}")
            
    except Exception as e:
        # Fallback to Mock Data per prompt if Semgrep fails or isn't installed
        findings.append({
            "id": "mock-sql-injection",
            "type": "SQL_INJECTION",
            "cwe": "CWE-89",
            "severity": "CRITICAL",
            "file": "tests/fixtures/vulnerable.py",
            "line": 42,
            "snippet": "cursor.execute('SELECT * FROM users WHERE id = ' + user_input)",
            "source": "semgrep" # MOCK
        })
        
    return findings
