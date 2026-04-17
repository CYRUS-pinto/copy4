"""
src/dev2_sast/sast_runner.py — Module 2: SAST + CVE Scanner
============================================================
ROLE IN PIPELINE: Static analysis. Orchestrates simultaneous scanning via LangChain 
RunnableParallel to find bugs before they're exploited.

WHAT IT DOES:
  1. Runs Semgrep, Regex Secrets, AST Analysis, and OSV/NVD CVE Checkers concurrently.
  2. Passes findings through the Semantic Analyst (Gemini 1.5 Pro) for dual-explanations.
  3. Writes structured findings back into the ZenithPayload AND .zenith_state/2_static.json.
"""

import os
import sys
import json
import tempfile
from pathlib import Path
from typing import Optional

_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

try:
    from src.shared.payload import ZenithPayload
except ImportError:
    from shared.payload import ZenithPayload

# Graceful degradation for LangChain
try:
    from langchain_core.runnables import RunnableParallel, RunnableLambda
    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

from src.dev2_sast.semgrep_wrapper import run_semgrep
from src.dev2_sast.cve_checker import check_manifest
from src.dev2_sast.secret_scanner import scan_text
from src.dev2_sast.ast_analyzer import analyze_ast
from src.dev2_sast.semantic_analyst import batch_analyze

STATE_DIR = Path(_PROJECT_ROOT) / ".zenith_state"

# ---------------------------------------------------------------------------
# RUNNABLE WRAPPERS
# ---------------------------------------------------------------------------

def run_semgrep_parallel(payload: ZenithPayload) -> list:
    """Run Semgrep safely from the payload."""
    if payload.input_type == "code_file" and payload.file_path:
        return run_semgrep(payload.file_path)
    elif payload.input_type == "code_file":
        # Write to temp file for semgrep
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as tmp:
            tmp.write(payload.raw_input)
            tmp_path = tmp.name
        try:
            return run_semgrep(tmp_path)
        finally:
            Path(tmp_path).unlink(missing_ok=True)
    return []

def run_osv_parallel(payload: ZenithPayload) -> list:
    """Extract CVEs from requirements manifest."""
    if payload.input_type == "dependency_manifest":
        return check_manifest(payload.raw_input)
    # Minimal static lookup for inline imports if it's a code file
    if payload.input_type == "code_file" and "import requests" in payload.raw_input:
        # Faux extraction for demo
        return check_manifest("requests==2.28.0\n")
    return []

def run_secret_parallel(payload: ZenithPayload) -> list:
    """Extract secrets via RegExp scanner."""
    if payload.input_type == "code_file" or payload.input_type == "config_file":
        return scan_text(payload.raw_input, payload.file_path or "inline_code")
    return []

def run_ast_parallel(payload: ZenithPayload) -> list:
    """Analyze AST logic flaws."""
    if payload.input_type == "code_file":
        return analyze_ast(payload.raw_input, payload.file_path or "inline_code")
    return []


# ---------------------------------------------------------------------------
# ORCHESTRATOR 
# ---------------------------------------------------------------------------

def run_sast(payload: ZenithPayload) -> ZenithPayload:
    """
    Module 2 entry point. Called by core_cli.py.

    Runs Semgrep, AST, Secrets, and OSV/NVD Checkers in parallel via LangChain. 
    Populates payload.sast_findings, cve_findings, threat_level.
    """
    print(f"\n[{'LangChain' if LANGCHAIN_AVAILABLE else 'Sequential'} Swarm] Initializing SAST Run...")
    
    # 1. ORCHESTRATE SWARM
    raw_sast = []
    raw_cves = []
    
    if LANGCHAIN_AVAILABLE:
        swarm = RunnableParallel(
            semgrep=RunnableLambda(run_semgrep_parallel),
            osv=RunnableLambda(run_osv_parallel),
            secrets=RunnableLambda(run_secret_parallel),
            ast=RunnableLambda(run_ast_parallel)
        )
        try:
            results = swarm.invoke(payload)
            raw_sast.extend(results.get("semgrep", []))
            raw_sast.extend(results.get("secrets", []))
            raw_sast.extend(results.get("ast", []))
            raw_cves.extend(results.get("osv", []))
        except Exception as e:
            print(f"Parallel Execution Failed: {e}. Falling back to sequential execution.")
            raw_sast.extend(run_semgrep_parallel(payload))
            raw_sast.extend(run_secret_parallel(payload))
            raw_sast.extend(run_ast_parallel(payload))
            raw_cves.extend(run_osv_parallel(payload))
    else:
        # Fallback if pip requirements are not met correctly
        raw_sast.extend(run_semgrep_parallel(payload))
        raw_sast.extend(run_secret_parallel(payload))
        raw_sast.extend(run_ast_parallel(payload))
        raw_cves.extend(run_osv_parallel(payload))
        
    # 2. ENRICH WITH LANGCHAIN GEMINI 1.5 PRO
    print("[Semantic Analyst] Enriching findings via LLM Agent...")
    payload.sast_findings = batch_analyze(raw_sast)
    payload.cve_findings = batch_analyze(raw_cves)
    
    # 3. ESCALATE THREAT LEVEL
    LEVELS = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    rev = {v: k for k, v in LEVELS.items()}
    score = LEVELS.get(payload.threat_level, 0)
    
    for finding in payload.sast_findings + payload.cve_findings:
        sev = finding.get("severity", "LOW").upper()
        if sev == "CRITICAL": score = max(score, LEVELS["CRITICAL"])
        if sev == "HIGH": score = max(score, LEVELS["HIGH"])
        
    if len(payload.sast_findings) >= 3:
        score = max(score, LEVELS["MEDIUM"])
        
    payload.threat_level = rev[score]
    
    # 4. EXPORT TO STATE BUS
    bus_payload = {
        "status": "OK",
        "summary": {
            "sast_count": len(payload.sast_findings),
            "cve_count": len(payload.cve_findings)
        },
        "findings": payload.sast_findings + payload.cve_findings
    }
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        (STATE_DIR / "2_static.json").write_text(json.dumps(bus_payload, indent=2))
        print("[Dev 2] Successfully pushed output to 2_static.json state bus.")
    except Exception as e:
        print(f"[Dev 2] Failed to populate side-car state JSON format. {e}")

    return payload

if __name__ == "__main__":
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)

    print(f"\n{'━'*60}")
    print(f"  🔍  ZENITH MODULE 2 — SAST + CVE SWARM (LANGCHAIN ENABLED)")
    print(f"{'━'*60}\n")

    p = ZenithPayload(
        input_type="code_file",
        raw_input=(
            "import subprocess\n"
            "from django.conf import settings\n"
            "def run(cmd):\n"
            "    AWS_ACCESS_KEY = 'AKIA1234567891234567'\n"
            "    subprocess.call(cmd, shell=True)   # shell injection!\n"
            "    eval(cmd) # CWE-94 AST Trap!\n"
        ),
        file_path=None,
        threat_level="LOW",
    )

    result = run_sast(p)
    print(f"\n  Threat Level : {Fore.RED}{result.threat_level}")
    print(f"  SAST Findings: {len(result.sast_findings)}")
    for f in result.sast_findings:
        print(f"    • [{f.get('source', '?')}] {f.get('id','?')} - {f.get('severity')}")

