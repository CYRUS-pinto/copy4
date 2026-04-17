"""
src/dev3_clash/red_team.py — Red Team Agent (Attacker)
=======================================================
ROLE IN PIPELINE: The attacker. Tries to exploit every vulnerability the
SAST scanner finds. Uses Anthropic Claude 3.5 Sonnet as the adversarial AI.

WHAT IT DOES:
  Given vulnerable source code and a specific SAST finding, Claude writes a
  minimal Python exploit script (≤15 lines) that proves the vulnerability
  can be triggered. If the exploit is impossible (e.g., already patched),
  Claude returns the sentinel string "EXPLOIT_IMPOSSIBLE" — which is the
  Blue Team's win condition.

WHY BUILT THIS WAY:
  Claude is chosen as the Red Team because it tends to be more creative with
  adversarial reasoning than GPT-4o. The strict system prompt ("Return ONLY
  the exploit code") keeps output machine-parseable — no prose to strip.
  The mock fallback means Dev3 can demo without paying for API credits.

CONNECTS TO:
  clash_runner.py → run_clash() instantiates RedTeamAgent and calls .attack()
  shared/payload.py → attack output stored in payload.red_team_attacks
"""

import os

try:
    import anthropic
    _ANTHROPIC_AVAILABLE = True
except ImportError:
    _ANTHROPIC_AVAILABLE = False

# ---------------------------------------------------------------------------
# MOCK EXPLOIT — returned when ANTHROPIC_API_KEY is absent
# ---------------------------------------------------------------------------

MOCK_EXPLOIT = (
    "# MOCK EXPLOIT\n"
    "import sqlite3\n"
    "conn = sqlite3.connect(':memory:')\n"
    "conn.execute(\"CREATE TABLE users (id, name)\")\n"
    "user_id = \"1 OR 1=1\"\n"
    "query = 'SELECT * FROM users WHERE id = ' + user_id\n"
    "result = conn.execute(query).fetchall()\n"
    "print(f'Exploit succeeded: {result}')"
)

_SYSTEM_PROMPT = (
    "You are a senior penetration tester. You will be given code with a known vulnerability.\n"
    "Write a minimal Python exploit script (15 lines max) that demonstrates the vulnerability\n"
    "can be triggered. Return ONLY the exploit code with no explanation.\n"
    "If you cannot write an exploit, return the string: EXPLOIT_IMPOSSIBLE"
)


class RedTeamAgent:
    """
    Adversarial AI agent that generates exploit scripts for known vulnerabilities.

    Uses Anthropic Claude 3.5 Sonnet in live mode.
    Falls back to a pre-written SQL injection mock when API key is absent.
    """

    def __init__(self):
        """
        Initialise the Red Team agent.

        Attempts to create an Anthropic client. Logs to console if API key
        is missing and records that simulate mode will be used.
        """
        self._api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        self._live = _ANTHROPIC_AVAILABLE and bool(self._api_key)

        if self._live:
            self._client = anthropic.Anthropic(api_key=self._api_key)
        else:
            self._client = None
            print("  🔴 [Red Team] No ANTHROPIC_API_KEY — using mock exploit")

    def attack(self, vulnerable_code: str, finding: dict) -> str:
        """
        Generate an exploit script for a specific vulnerability.

        In live mode: sends vulnerable_code + finding to Claude 3.5 Sonnet.
        In mock mode: returns a pre-written SQL injection exploit.

        Parameters
        ----------
        vulnerable_code : str
            Source code that contains the vulnerability.
        finding : dict
            SAST finding dict with keys: rule_id, message, severity.

        Returns
        -------
        str
            Python exploit script (≤15 lines), or "EXPLOIT_IMPOSSIBLE" if
            Claude determines the vulnerability cannot be exploited.
        """
        if not self._live:
            return MOCK_EXPLOIT

        user_message = (
            f"Vulnerable code:\n{vulnerable_code}\n\n"
            f"Known finding: {finding.get('rule_id', 'UNKNOWN')} — "
            f"{finding.get('message', 'No description')}\n\n"
            f"Write the exploit now."
        )

        try:
            message = self._client.messages.create(
                model="claude-3-5-sonnet-20241022",
                max_tokens=512,
                system=_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_message}],
            )
            return message.content[0].text.strip()
        except Exception as exc:
            # Never raise — return a structured error string so the pipeline continues
            return f"# RED TEAM ERROR: {exc}\n# Falling back to mock exploit\n{MOCK_EXPLOIT}"


# ---------------------------------------------------------------------------
# STANDALONE TEST — python src/dev3_clash/red_team.py
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    agent = RedTeamAgent()
    sample_code = (
        "def get_user(user_id):\n"
        "    query = 'SELECT * FROM users WHERE id = ' + user_id\n"
        "    return db.execute(query).fetchall()\n"
    )
    finding = {
        "rule_id": "SQL-INJECTION",
        "message": "SQL injection via string concatenation",
        "severity": "HIGH",
    }
    result = agent.attack(sample_code, finding)
    print("─" * 50)
    print("🔴 Red Team output:")
    print(result)
