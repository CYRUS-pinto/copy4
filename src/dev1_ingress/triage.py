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
    Deterministic, zero AI guessing.
    
    Parameters:
        file_path (Optional[str]): The path of the file to inspect.
        
    Returns:
        str: "dependency_manifest", "source_code", "config_file", "template", "executable", or "other".
    """
    if file_path is None or file_path == "":
        return "prompt_string"
    
    filename = os.path.basename(file_path).lower()
    
    manifests = {"requirements.txt", "package.json", "yarn.lock", "go.mod", "pom.xml", "cargo.toml"}
    if filename in manifests:
        return "dependency_manifest"
        
    _, ext = os.path.splitext(filename)
    
    code_exts = {".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".cpp", ".rb", ".php", ".sh"}
    if ext in code_exts:
        return "source_code"
        
    config_exts = {".env", ".yaml", ".yml", ".cfg", ".ini", ".properties"}
    if ext in config_exts:
        return "config_file"
        
    template_exts = {".html", ".htm", ".jinja", ".j2"}
    if ext in template_exts:
        return "template"
        
    exe_exts = {".exe", ".bin", ".so", ".dll", ".wasm"}
    if ext in exe_exts:
        return "executable"
        
    return "other"

if __name__ == "__main__":
    # Smoke tests
    assert triage_input("app.py") == "source_code"
    assert triage_input("requirements.txt") == "dependency_manifest"
    assert triage_input("program.exe") == "executable"
    assert triage_input("config.yaml") == "config_file"
    assert triage_input("index.html") == "template"
    assert triage_input("server.log") == "other"
    assert triage_input(None) == "prompt_string"
    print("Triage tests passed.")
