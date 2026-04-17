"""
src/dev2_sast/sast_runner.py — Module 2: SAST + CVE Scanner
============================================================
ROLE IN PIPELINE: Static analysis. Finds bugs before they're exploited.

WHAT IT DOES:
  1. Runs Semgrep (a fast, open-source SAST tool) on the submitted code file.
  2. Queries the OSV.dev API (free, no key required) for known CVEs in any 
     dependencies detected in the input.
  3. Queries NVD NIST as a secondary CVE source (optional API key).
  4. Writes structured findings back into the ZenithPayload.

WHY BUILT THIS WAY:
  - Semgrep is subprocess-based: we shell out so we don't need to import 
    semgrep's Python API (which varies by version). Safer and more portable.
  - OSV.dev is the canonical open database used by Google, GitHub, and PyPI 
    for vulnerability data — much better coverage than rolling our own regex.
  - All network calls are wrapped in try/except so a flaky internet connection 
    or missing API key never crashes the demo.

CONNECTS TO:
  shared/payload.py    → Reads raw_input, file_path, input_type.
                         Writes sast_findings, cve_findings, threat_level.
  core_cli.py          → Called as run_sast(payload: ZenithPayload).
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

import requests

_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

try:
    from src.shared.payload import ZenithPayload
except ImportError:
    from shared.payload import ZenithPayload


# ---------------------------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------------------------

OSV_API_URL = "https://api.osv.dev/v1/query"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEMGREP_TIMEOUT = 30  # seconds before we give up on semgrep

# Semgrep rule sets to run — "auto" uses Semgrep's recommended pack.
SEMGREP_RULESETS = ["auto"]


# ---------------------------------------------------------------------------
# SAST — SEMGREP WRAPPER
# ---------------------------------------------------------------------------

def run_semgrep(file_path: str) -> list[dict]:
    """
    Execute Semgrep on a single file and return structured findings.

    Calls the Semgrep CLI via subprocess and parses the JSON output.
    Returns an empty list if Semgrep is not installed or the file is 
    not a recognised code type.

    Parameters
    ----------
    file_path : str
        Path to the source file to analyse.

    Returns
    -------
    list[dict]
        Each dict has: rule_id, severity, message, line, col, file.
    """
    if not Path(file_path).exists():
        return [{"error": f"File not found: {file_path}"}]

    import shutil
    semgrep_bin = shutil.which("semgrep", path=os.path.dirname(sys.executable)) or "semgrep"

    cmd = [
        semgrep_bin,
    ]
    for ruleset in SEMGREP_RULESETS:
        cmd.extend(["--config", ruleset])
    cmd.extend([
        "--json",
        "--quiet",
        "--timeout", str(SEMGREP_TIMEOUT),
        file_path,
    ])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SEMGREP_TIMEOUT + 5,
        )
        raw = result.stdout.strip()
        if not raw:
            return []
        data = json.loads(raw)
        findings = []
        for r in data.get("results", []):
            findings.append({
                "rule_id": r.get("check_id", "unknown"),
                "severity": r.get("extra", {}).get("severity", "unknown"),
                "message": r.get("extra", {}).get("message", ""),
                "line": r.get("start", {}).get("line", -1),
                "col": r.get("start", {}).get("col", -1),
                "file": r.get("path", file_path),
            })
        return findings
    except FileNotFoundError:
        return [{"warning": "Semgrep not installed — install with: pip install semgrep"}]
    except subprocess.TimeoutExpired:
        return [{"warning": "Semgrep timed out"}]
    except json.JSONDecodeError as exc:
        return [{"warning": f"Semgrep JSON parse error: {exc}"}]
    except Exception as exc:
        return [{"error": f"Semgrep unexpected error: {exc}"}]


def run_semgrep_on_string(code: str, lang_hint: str = "python") -> list[dict]:
    """
    Run Semgrep on a raw code string by writing it to a temp file first.

    Parameters
    ----------
    code : str
        Source code to analyse.
    lang_hint : str
        File extension hint (e.g. "python", "javascript").

    Returns
    -------
    list[dict]
        Semgrep findings as structured dicts.
    """
    ext_map = {
        "python": ".py", "javascript": ".js", "typescript": ".ts",
        "java": ".java", "go": ".go", "ruby": ".rb", "php": ".php",
    }
    ext = ext_map.get(lang_hint, ".py")

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=ext, delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(code)
        tmp_path = tmp.name

    try:
        return run_semgrep(tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# CVE SCANNER — OSV.dev
# ---------------------------------------------------------------------------

def extract_python_packages(content: str) -> list[dict]:
    """
    Parse a requirements.txt-style manifest and extract package names + versions.

    Handles common formats:
      requests==2.20.0
      flask>=1.0,<2.0
      django  (no pin)

    Parameters
    ----------
    content : str
        Raw text of a dependency manifest.

    Returns
    -------
    list[dict]
        Each dict: {"name": str, "version": Optional[str]}
    """
    packages = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip extras like requests[security]
        line = re.sub(r"\[.*?\]", "", line)
        match = re.match(r"^([A-Za-z0-9_\-\.]+)\s*([=<>!~]+)\s*([^\s,;]+)?", line)
        if match:
            name = match.group(1)
            version = match.group(3) if match.group(3) else None
            packages.append({"name": name, "version": version})
    return packages


def query_osv_for_package(package_name: str, version: Optional[str], ecosystem: str = "PyPI") -> list[dict]:
    """
    Query the OSV.dev API for known vulnerabilities for a single package.

    OSV.dev is free, no API key needed, and is the same database GitHub 
    Dependabot uses.

    Parameters
    ----------
    package_name : str
        Package name (e.g., "requests").
    version : Optional[str]
        Specific version to check (improves accuracy).
    ecosystem : str
        Package ecosystem — "PyPI", "npm", "Go", etc.

    Returns
    -------
    list[dict]
        List of CVE records with id, summary, severity, fixed_versions.
    """
    payload_body: dict = {
        "package": {
            "name": package_name,
            "ecosystem": ecosystem,
        }
    }
    if version:
        payload_body["version"] = version

    try:
        resp = requests.post(OSV_API_URL, json=payload_body, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        vulns = []
        for vuln in data.get("vulns", [])[:5]:  # cap at 5 per package
            severity = "UNKNOWN"
            for sev in vuln.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    try:
                        score_raw = sev.get("score", 0)
                        # some osv records return a cvss vector string here instead of a float
                        if isinstance(score_raw, str) and score_raw.startswith("CVSS"):
                            score = 7.0 # Default to HIGH if we can't parse the vector easily
                        else:
                            score = float(score_raw)
                        
                        severity = (
                            "CRITICAL" if score >= 9.0 else
                            "HIGH"     if score >= 7.0 else
                            "MEDIUM"   if score >= 4.0 else
                            "LOW"
                        )
                    except ValueError:
                        severity = "HIGH"
                    break
            fixed = []
            for aff in vuln.get("affected", []):
                for r in aff.get("ranges", []):
                    for ev in r.get("events", []):
                        if "fixed" in ev:
                            fixed.append(ev["fixed"])
            vulns.append({
                "cve_id": vuln.get("id", "N/A"),
                "package": f"{package_name}=={version}" if version else package_name,
                "summary": vuln.get("summary", "No summary available")[:200],
                "severity": severity,
                "fixed_versions": fixed[:3],
            })
        return vulns
    except requests.RequestException as exc:
        return [{"warning": f"OSV API error for {package_name}: {exc}"}]
    except Exception as exc:
        return [{"error": f"CVE lookup failed for {package_name}: {exc}"}]


def query_nvd_for_package(package_name: str, version: Optional[str] = None) -> list[dict]:
    """
    Query the NVD NIST API for CVEs dynamically.
    Optional: uses NVD_API_KEY from os.environ to avoid rate limits.
    """
    api_key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    params = {"keywordSearch": package_name}
    try:
        # 5 second timeout to prevent hanging the pipeline if NVD is slow
        resp = requests.get(NVD_API_URL, params=params, headers=headers, timeout=5)
        resp.raise_for_status()
        data = resp.json()
        
        vulns = []
        for v in data.get("vulnerabilities", [])[:3]:
            cve = v.get("cve", {})
            cve_id = cve.get("id", "N/A")
            descriptions = [d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"]
            summary = descriptions[0] if descriptions else "No summary available"
            
            # Severity
            severity = "UNKNOWN"
            metrics = cve.get("metrics", {})
            cvss = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
            if cvss:
                severity = cvss[0].get("cvssData", {}).get("baseSeverity", "UNKNOWN").upper()
                
            vulns.append({
                "cve_id": cve_id,
                "package": package_name,
                "summary": summary[:200],
                "severity": severity,
                "fixed_versions": [], # NVD data structure for fixed_versions is complex, we omit for demo
                "source": "NVD"
            })
        return vulns
    except requests.RequestException as exc:
        return [{"warning": f"NVD API error for {package_name}: {exc}"}]
    except Exception as exc:
        return [{"error": f"NVD lookup failed for {package_name}: {exc}"}]


def scan_dependencies_for_cves(content: str, input_type: str) -> list[dict]:
    """
    Orchestrate CVE scanning for all packages in a manifest or embedded imports.

    For "dependency_manifest": parse packages and query OSV.
    For "code_file": detect import statements and do a best-effort lookup.

    Parameters
    ----------
    content : str
        File/manifest content.
    input_type : str
        "dependency_manifest" | "code_file" | "prompt_string"

    Returns
    -------
    list[dict]
        Merged list of CVE records from all packages.
    """
    all_cves: list[dict] = []

    if input_type == "dependency_manifest":
        packages = extract_python_packages(content)
    elif input_type == "code_file":
        # Extract top-level imports from Python code
        imported = re.findall(r"^(?:import|from)\s+([a-zA-Z_][a-zA-Z0-9_]*)", content, re.MULTILINE)
        # Filter out stdlib
        stdlib = {"os", "sys", "re", "json", "pathlib", "typing", "subprocess",
                  "tempfile", "math", "random", "datetime", "collections", "functools",
                  "itertools", "io", "time", "logging", "copy", "dataclasses", "enum"}
        packages = [{"name": m, "version": None} for m in set(imported) if m not in stdlib]
    else:
        return []

    for pkg in packages[:10]:  # limit to 10 packages to stay within demo time
        cves = query_osv_for_package(pkg["name"], pkg.get("version"))
        all_cves.extend(cves)
        
        # NVD Secondary Scan 
        nvd_cves = query_nvd_for_package(pkg["name"], pkg.get("version"))
        all_cves.extend(nvd_cves)

    return all_cves


# ---------------------------------------------------------------------------
# THREAT LEVEL ESCALATION
# ---------------------------------------------------------------------------

def escalate_threat_level(current: str, sast: list[dict], cves: list[dict]) -> str:
    """
    Recalculate the overall threat level after SAST + CVE results are in.

    Escalation rules (never downgrade):
    - Any CRITICAL CVE → CRITICAL
    - Any HIGH sast finding or CVE → at least HIGH
    - 3+ sast findings → at least MEDIUM

    Parameters
    ----------
    current : str
        Threat level from Module 1 ("LOW"/"MEDIUM"/"HIGH"/"CRITICAL").
    sast : list[dict]
        Semgrep findings.
    cves : list[dict]
        CVE records from OSV.

    Returns
    -------
    str
        Updated threat level.
    """
    LEVELS = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    rev = {v: k for k, v in LEVELS.items()}
    score = LEVELS.get(current, 0)

    for cve in cves:
        score = max(score, LEVELS.get(cve.get("severity", "LOW"), 0))

    high_severity_sast = [f for f in sast if f.get("severity", "").upper() in ("HIGH", "ERROR", "CRITICAL")]
    if high_severity_sast:
        score = max(score, LEVELS["HIGH"])
    elif len(sast) >= 3:
        score = max(score, LEVELS["MEDIUM"])

    return rev[score]


# ---------------------------------------------------------------------------
# PUBLIC INTERFACE
# ---------------------------------------------------------------------------

def run_sast(payload: ZenithPayload) -> ZenithPayload:
    """
    Module 2 entry point. Called by core_cli.py.

    Runs Semgrep on code files and/or queries OSV for CVEs. 
    Populates payload.sast_findings, cve_findings, thread_level.

    Parameters
    ----------
    payload : ZenithPayload
        Partially filled payload from Module 1.

    Returns
    -------
    ZenithPayload
        Payload updated with SAST and CVE data.
    """
    # --- SAST ---
    if payload.input_type == "code_file" and payload.file_path:
        payload.sast_findings = run_semgrep(payload.file_path)
    elif payload.input_type == "code_file":
        payload.sast_findings = run_semgrep_on_string(payload.raw_input)
    else:
        payload.sast_findings = []  # no SAST for prompt strings

    # --- CVE SCAN ---
    payload.cve_findings = scan_dependencies_for_cves(payload.raw_input, payload.input_type)

    # --- UPDATE THREAT LEVEL ---
    payload.threat_level = escalate_threat_level(
        payload.threat_level,
        payload.sast_findings,
        payload.cve_findings,
    )

    return payload


# ---------------------------------------------------------------------------
# STANDALONE DEMO — python src/dev2_sast/sast_runner.py
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    if sys.stdout.encoding != 'utf-8':
        try:
            sys.stdout.reconfigure(encoding='utf-8')
        except Exception:
            pass

    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)

    print(f"\n{'━'*60}")
    print(f"  🔍  ZENITH MODULE 2 — SAST + CVE SCANNER")
    print(f"{'━'*60}\n")

    # Test 1: Vulnerable Python code
    from shared.payload import ZenithPayload as P
    p = P(
        input_type="code_file",
        raw_input=(
            "import subprocess\n"
            "import pickle\n"
            "def run(cmd):\n"
            "    subprocess.call(cmd, shell=True)   # shell injection!\n"
            "data = pickle.loads(user_input)         # deserialization!\n"
        ),
        file_path=None,
        threat_level="LOW",
    )

    print("  📄 Test: Vulnerable Python snippet")
    result = run_sast(p)
    print(f"  Threat Level : {Fore.RED}{result.threat_level}")
    print(f"  SAST Findings: {len(result.sast_findings)}")
    for f in result.sast_findings[:3]:
        if "warning" in f:
            print(f"    • ⚠ {f['warning']}")
        elif "error" in f:
            print(f"    • ❌ {f['error']}")
        else:
            print(f"    • {f.get('rule_id','?')} @ line {f.get('line','?')}: {f.get('message','?')[:80]}")

    # Test 2: Known vulnerable dependency
    print(f"\n  📦 Test: requirements.txt with old packages")
    p2 = P(
        input_type="dependency_manifest",
        raw_input="requests==2.18.0\nDjango==2.1.0\nflask==0.12.0",
        file_path="requirements.txt",
        threat_level="LOW",
    )
    result2 = run_sast(p2)
    print(f"  Threat Level : {Fore.YELLOW}{result2.threat_level}")
    print(f"  CVE Findings : {len(result2.cve_findings)}")
    for c in result2.cve_findings[:10]:
        if "warning" in c:
            print(f"    • ⚠ {c['warning'][:70]}...")
        elif "error" in c:
            print(f"    • ❌ {c['error'][:70]}...")
        else:
            print(f"    • {c.get('cve_id','?')} [{c.get('severity','?')}]: {c.get('summary','')[:70]}")
    print()
