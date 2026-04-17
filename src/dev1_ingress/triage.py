"""
src/dev1_ingress/triage.py
===========================
File Type Router.
"""
import os
from typing import Optional

def triage_input(file_path: Optional[str]) -> str:
    """
    Classifies the input type based on the file extension and naming conventions.
    
    Parameters:
        file_path (Optional[str]): The path of the file to inspect.
        
    Returns:
        str: "source_code", "manifest", "executable", "config", "prompt_string", or "unknown".
    """
    if file_path is None or file_path == "":
        return "prompt_string"
    
    filename = os.path.basename(file_path).lower()
    
    manifests = {"requirements.txt", "package.json", "pipfile", "pyproject.toml", "cargo.toml", "go.mod"}
    if filename in manifests:
        return "manifest"
        
    _, ext = os.path.splitext(filename)
    
    code_exts = {".py", ".js", ".ts", ".java", ".go", ".rs", ".c", ".cpp", ".cs"}
    if ext in code_exts:
        return "source_code"
        
    exe_exts = {".exe", ".bin", ".so", ".dll", ".wasm"}
    if ext in exe_exts:
        return "executable"
        
    config_exts = {".env", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg"}
    if ext in config_exts:
        return "config"
        
    return "unknown"

if __name__ == "__main__":
    # Smoke tests
    assert triage_input("app.py") == "source_code"
    assert triage_input("requirements.txt") == "manifest"
    assert triage_input("program.exe") == "executable"
    assert triage_input("config.yaml") == "config"
    assert triage_input(None) == "prompt_string"
    assert triage_input("unknown.xyz") == "unknown"
    print("Triage tests passed.")
