"""
src/dev2_sast/ast_analyzer.py
=============================
Native Python AST parser to catch dangerous functions (eval, exec, compile),
SQL injection via execute(), Shell injection via os.system(), and hardcoded strings.
"""
import ast
from typing import List, Dict, Any

class ZenithNodeVisitor(ast.NodeVisitor):
    def __init__(self, filename: str):
        self.filename = filename
        self.findings = []
        
    def add_finding(self, node: ast.AST, vul_type: str, severity: str, snippet: str, cwe: str):
        self.findings.append({
            "id": f"AST_{vul_type}",
            "type": vul_type,
            "cwe": cwe,
            "severity": severity,
            "file": self.filename,
            "line": getattr(node, 'lineno', 1),
            "snippet": snippet,
            "source": "ast-analyzer"
        })

    def visit_Call(self, node: ast.Call):
        # Catch eval, exec, compile
        func_name = None
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            if func_name in ("eval", "exec", "compile"):
                self.add_finding(node, "CODE_INJECTION", "CRITICAL", f"Dangerous call to {func_name}()", "CWE-94")
                
        # Catch os.system / subprocess calls
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
            if func_name == "system" and isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                self.add_finding(node, "SHELL_INJECTION", "CRITICAL", "os.system() call found", "CWE-78")
            if func_name in ("Popen", "run", "call", "check_output") and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                self.add_finding(node, "SHELL_INJECTION", "CRITICAL", f"subprocess.{func_name}() call found", "CWE-78")
                
            # Catch .execute() for SQL Injection
            if func_name == "execute":
                # Look for string formatting/concatenation inside execute arguments
                if node.args:
                    arg = node.args[0]
                    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                        # cursor.execute("SELECT * FROM x WHERE id = %s" % user_input)
                        self.add_finding(node, "SQL_INJECTION", "CRITICAL", ".execute() using string formatting (%)", "CWE-89")
                    elif isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
                        # cursor.execute("SELECT * FROM x WHERE id = {}".format(user_input))
                        self.add_finding(node, "SQL_INJECTION", "CRITICAL", ".execute() using .format()", "CWE-89")
                    elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                        # cursor.execute("SELECT * FROM x WHERE id = " + user_input)
                        self.add_finding(node, "SQL_INJECTION", "CRITICAL", ".execute() using string concatenation (+)", "CWE-89")
                    elif isinstance(arg, ast.JoinedStr):
                        # cursor.execute(f"SELECT * FROM x WHERE id = {user_input}")
                        self.add_finding(node, "SQL_INJECTION", "CRITICAL", ".execute() using f-string", "CWE-89")
                        
        self.generic_visit(node)
        
    def visit_Assign(self, node: ast.Assign):
        # Look for hardcoded passwords in variable assignments
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    name = target.id.lower()
                    if any(x in name for x in ("password", "pwd", "secret", "token", "api_key", "apikey")):
                        self.add_finding(node, "HARDCODED_SECRET", "HIGH", f"Assignment to '{target.id}' with hardcoded literal", "CWE-798")
        self.generic_visit(node)


def analyze_ast(content: str, filename: str) -> List[Dict[str, Any]]:
    """Parses python source code into an AST and analyses dangerous patterns."""
    try:
        tree = ast.parse(content)
        visitor = ZenithNodeVisitor(filename)
        visitor.visit(tree)
        return visitor.findings
    except SyntaxError:
        return [] # Can't AST parse broken python files
