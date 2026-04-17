"""
src/dev3_clash/blue_team.py — Blue Team Agent (Defender)
=========================================================
ROLE IN PIPELINE: The defender. Given an exploit, patches the vulnerable code
to make the attack impossible. Uses OpenAI GPT-4o as the defensive AI.

WHAT IT DOES:
  Given the original vulnerable code, the Red Team's exploit script, and the
  SAST finding that triggered the clash, GPT-4o rewrites the vulnerable
  function(s) using secure coding best practices: parameterised queries,
  input validation, allowlisting, etc.

WHY BUILT THIS WAY:
  GPT-4o is chosen as the Blue Team because it follows strict output
  formatting instructions reliably — the system prompt says "no markdown
  code blocks" and GPT-4o respects that, keeping the patch directly
  executable. The mock fallback demonstrates a parameterised query fix so
  the demo has a real, visual "before vs after" even without an API key.

CONNECTS TO:
  clash_runner.py → run_clash() instantiates BlueTeamAgent and calls .patch()
  shared/payload.py → patch output stored in payload.blue_team_patches
"""

import os

try:
    from openai import OpenAI
    _OPENAI_AVAILABLE = True
except ImportError:
    _OPENAI_AVAILABLE = False

# ---------------------------------------------------------------------------
# MOCK PATCH — returned when OPENAI_API_KEY is absent
# ---------------------------------------------------------------------------

MOCK_PATCH = (
    "# PATCHED BY BLUE TEAM\n"
    "import sqlite3\n"
    "\n"
    "def get_user(user_id):\n"
    "    conn = sqlite3.connect('users.db')\n"
    "    query = 'SELECT * FROM users WHERE id = ?'\n"
    "    return conn.execute(query, (user_id,)).fetchall()"
)

_SYSTEM_PROMPT = (
    "You are a senior security engineer. You will be given vulnerable code, an exploit\n"
    "that successfully attacks it, and the specific vulnerability finding.\n"
    "Rewrite ONLY the vulnerable function(s) to be secure. Use parameterized queries,\n"
    "input validation, and secure coding best practices.\n"
    "Return ONLY the fixed code. No explanation. No markdown code blocks."
)


class BlueTeamAgent:
    """
    Defensive AI agent that generates secure patches for exploited vulnerabilities.

    Uses OpenAI GPT-4o in live mode.
    Falls back to a pre-written parameterised query patch when API key is absent.
    """

    def __init__(self):
        """
        Initialise the Blue Team agent.

        Attempts to create an OpenAI client. Logs to console if API key
        is missing and records that simulate mode will be used.
        """
        self._api_key = os.environ.get("OPENAI_API_KEY", "")
        self._live = _OPENAI_AVAILABLE and bool(self._api_key)

        if self._live:
            self._client = OpenAI(api_key=self._api_key)
        else:
            self._client = None
            print("  🔵 [Blue Team] No OPENAI_API_KEY — using mock patch")

    def patch(self, vulnerable_code: str, attack_script: str, finding: dict) -> str:
        """
        Generate a secure patch for a vulnerability that has been successfully exploited.

        In live mode: sends vulnerable_code + attack_script + finding to GPT-4o.
        In mock mode: returns a pre-written parameterised query patch.

        Parameters
        ----------
        vulnerable_code : str
            Original source code containing the vulnerability.
        attack_script : str
            The Red Team's exploit script that proved the vulnerability is real.
        finding : dict
            SAST finding dict with keys: rule_id, message, severity.

        Returns
        -------
        str
            Secure, patched Python code with no markdown formatting.
        """
        if not self._live:
            return MOCK_PATCH

        user_message = (
            f"Vulnerable code:\n{vulnerable_code}\n\n"
            f"Exploit that breaks it:\n{attack_script}\n\n"
            f"Finding: {finding.get('message', 'No description')}\n\n"
            f"Write the patched code now."
        )

        try:
            resp = self._client.chat.completions.create(
                model="gpt-4o",
                max_tokens=512,
                messages=[
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": user_message},
                ],
            )
            return resp.choices[0].message.content.strip()
        except Exception as exc:
            # Never raise — return mock patch so the pipeline continues
            return f"# BLUE TEAM ERROR: {exc}\n# Falling back to mock patch\n{MOCK_PATCH}"


# ---------------------------------------------------------------------------
# STANDALONE TEST — python src/dev3_clash/blue_team.py
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    agent = BlueTeamAgent()
    sample_code = (
        "def get_user(user_id):\n"
        "    query = 'SELECT * FROM users WHERE id = ' + user_id\n"
        "    return db.execute(query).fetchall()\n"
    )
    sample_attack = (
        "user_id = \"1 OR 1=1\"\n"
        "query = 'SELECT * FROM users WHERE id = ' + user_id\n"
        "result = db.execute(query).fetchall()\n"
        "print(f'Got all rows: {result}')\n"
    )
    finding = {
        "rule_id": "SQL-INJECTION",
        "message": "SQL injection via string concatenation",
        "severity": "HIGH",
    }
    result = agent.patch(sample_code, sample_attack, finding)
    print("─" * 50)
    print("🔵 Blue Team output:")
    print(result)
