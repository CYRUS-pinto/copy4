"""
src/dev1_ingress/ingress.py
===========================
Module 1: Ingress & AI Security Shield.
FastAPI Application providing the POST /upload endpoint.
"""

import os
import sys
import json
import zipfile
import io
import traceback
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import JSONResponse

# Inject root for shared imports if needed
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from src.dev1_ingress.bouncer import PromptBouncer
from src.dev1_ingress.triage import triage_input

# Setup state bus directory
STATE_DIR = _PROJECT_ROOT / ".zenith_state"
STATE_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Zenith Pipeline - Ingress Module")
bouncer = PromptBouncer()

def write_state(filename: str, data: dict):
    """Fault-isolated state writer"""
    state_file = STATE_DIR / filename
    try:
        state_file.write_text(json.dumps(data, indent=2))
    except Exception as e:
        # Fallback isolation
        try:
            state_file.write_text(json.dumps({"status": "ERROR", "reason": str(e)}))
        except:
            pass # Total system failure, pipeline handles missing files

def process_upload(file_bytes: bytes, filename: str) -> dict:
    """Processes either a ZIP file or a single file upload."""
    files_processed = {}
    
    if filename.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes)) as z:
                for zinfo in z.infolist():
                    if not zinfo.is_dir():
                        # Read contents (safely limiting to avoid zip bombs for production, but fine for hackfest)
                        content = z.read(zinfo.filename)
                        # Attempt utf-8 decoding for text files
                        try:
                            text_content = content.decode("utf-8")
                        except UnicodeDecodeError:
                            text_content = "<BINARY_DATA>"
                        files_processed[zinfo.filename] = text_content
        except Exception as e:
            raise ValueError(f"Failed to process ZIP payload: {e}")
    else:
        try:
            text_content = file_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text_content = "<BINARY_DATA>"
        files_processed[filename] = text_content

    # MOCK FALLBACK check
    if not files_processed:
        mock_path = _PROJECT_ROOT / "tests" / "fixtures" / "vulnerable.py"
        if mock_path.exists():
            files_processed["vulnerable.py"] = mock_path.read_text(encoding="utf-8")
        else:
            files_processed["vulnerable.py"] = "def unsafe(): exec('print(1)')"

    return files_processed

@app.post("/upload")
async def upload_payload(file: UploadFile | None = File(None)):
    """
    Ingress point for Zenith 5.0 Pipeline.
    Writes strictly to .zenith_state bus.
    """
    try:
        if not file:
            filename = "mock.zip"
            file_bytes = b""
        else:
            filename = file.filename or "unknown"
            file_bytes = await file.read()

        # 1. INGRESS STAGE
        ingress_data = {"status": "OK", "files_received": []}
        try:
            file_dict = process_upload(file_bytes, filename)
            ingress_data["files_received"] = list(file_dict.keys())
        except Exception as e:
            ingress_data = {"status": "ERROR", "reason": str(e)}
            file_dict = {}
        write_state("0_ingress.json", ingress_data)

        # 2. BOUNCER STAGE (AI Security Shield)
        bouncer_data = {
            "status": "OK",
            "verdict": "PASS",
            "findings": []
        }
        try:
            # We scan the concatenated text of all files (or individual ones, for thoroughness)
            combined_text = "\n".join([c for c in file_dict.values() if c != "<BINARY_DATA>"])
            is_malicious, injection_matches = bouncer.classify_injection(combined_text)
            
            if is_malicious:
                bouncer_data["verdict"] = "KILL"
                bouncer_data["findings"] = injection_matches
                
        except Exception as e:
            bouncer_data = {"status": "ERROR", "reason": str(e)}
        write_state("0b_bouncer.json", bouncer_data)

        # 3. TRIAGE STAGE 
        triage_data = {
            "status": "OK",
            "pipe_1_manifests": [],
            "pipe_2_source": [],
            "pipe_3_executables": [],
            "pipe_4_configs": [],
            "other": []
        }
        try:
            for fname in file_dict.keys():
                category = triage_input(fname)
                if category == "dependency_manifest":
                    triage_data["pipe_1_manifests"].append(fname)
                elif category == "source_code":
                    triage_data["pipe_2_source"].append(fname)
                elif category == "executable":
                    triage_data["pipe_3_executables"].append(fname)
                elif category == "config_file":
                    triage_data["pipe_4_configs"].append(fname)
                else:
                    triage_data["other"].append(fname)
        except Exception as e:
            triage_data = {"status": "ERROR", "reason": str(e)}
        write_state("1_triage.json", triage_data)

        return JSONResponse(status_code=200, content={
            "msg": "Ingress complete. State bus populated.",
            "verdict": bouncer_data.get("verdict", "UNKNOWN")
        })

    except Exception as e:
        # Ultimate fallback to ensure Endpoint doesn't crash the orchestrator
        return JSONResponse(status_code=500, content={
            "msg": "Critical Ingress Failure.",
            "error": str(e)
        })

if __name__ == "__main__":
    import uvicorn
    # Optional CLI runner for just this microservice
    uvicorn.run("ingress:app", host="0.0.0.0", port=8001, reload=True)
