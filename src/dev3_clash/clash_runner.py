"""
src/dev3_clash/clash_runner.py — Module 3 Orchestrator: Red/Blue Adversarial Clash
====================================================================================
ROLE IN PIPELINE: The "AI vs AI" battle arena — the demo showstopper.

WHAT IT DOES:
  Orchestrates up to 3 rounds of adversarial clash between:
    🔴 Red Team  (Claude 3.5)  — attacks the vulnerable code
    🔵 Blue Team (GPT-4o)      — patches the code after each attack

  Round loop:
    1. Red Team attacks current_code → exploit script
    2. If "EXPLOIT_IMPOSSIBLE" in exploit → Blue Team wins, verdict = PATCHED
    3. Blue Team patches current_code using the exploit → secure code
    4. current_code = patch  (next round attacks the NEW patch)
    5. After MAX_ROUNDS without EXPLOIT_IMPOSSIBLE → verdict = UNRESOLVED

WHY BUILT THIS WAY:
  The verdict is driven by the attacker, not the defender. Only Claude
  deciding "I cannot exploit this anymore" constitutes a verified win —
  any other outcome means human review is needed. This is how real
  adversarial validation works in production red teams.

CONNECTS TO:
  red_team.py       → RedTeamAgent.attack()
  blue_team.py      → BlueTeamAgent.patch()
  shared/payload.py → Reads sast_findings, raw_input.
                      Writes red_team_attacks, blue_team_patches,
                      clash_rounds, clash_verdict, patch_status, raw_input.
  core_cli.py       → Called as run_clash(payload: ZenithPayload)
"""

import os
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# PATH RESOLUTION — works both via importlib (core_cli) and direct python run
# ---------------------------------------------------------------------------
_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

try:
    from src.shared.payload import ZenithPayload
except ImportError:
    from shared.payload import ZenithPayload  # type: ignore[no-redef]

try:
    from .red_team import RedTeamAgent
    from .blue_team import BlueTeamAgent
except ImportError:
    from red_team import RedTeamAgent
    from blue_team import BlueTeamAgent

MAX_ROUNDS = 3


# ---------------------------------------------------------------------------
# PUBLIC INTERFACE
# ---------------------------------------------------------------------------

def run_clash(payload: ZenithPayload) -> ZenithPayload:
    """
    Orchestrate up to 3 Red vs Blue rounds against the payload's findings.

    Stops early when:
    - Red Team returns a string containing "EXPLOIT_IMPOSSIBLE" (Blue wins).
    - MAX_ROUNDS (3) is reached without that signal (verdict: UNRESOLVED).

    After the loop, the final Blue Team patch replaces payload.raw_input so
    Module 4 verifies the *patched* code, not the original.

    Parameters
    ----------
    payload : ZenithPayload
        Payload from Modules 1 + 2. Must have raw_input and sast_findings.

    Returns
    -------
    ZenithPayload
        Updated with red_team_attacks, blue_team_patches, clash_rounds,
        clash_verdict, patch_status.
    """
    # Skip if there is nothing for the agents to fight over
    has_findings = (
        payload.sast_findings
        or payload.cve_findings
        or payload.injections_detected
    )
    if not has_findings:
        print("  ⏭  No findings — skipping clash")
        payload.clash_verdict = "SKIPPED"
        payload.patch_status = "SKIPPED"
        return payload

    current_code = payload.raw_input

    # Use first SAST finding if available; fall back to a generic finding
    finding = payload.sast_findings[0] if payload.sast_findings else {
        "rule_id": "GENERIC-VULN",
        "message": "Potential vulnerability detected",
        "severity": "HIGH",
    }

    red = RedTeamAgent()
    blue = BlueTeamAgent()

    for round_num in range(1, MAX_ROUNDS + 1):
        payload.clash_rounds = round_num

        # ── RED ATTACKS ───────────────────────────────────────────────────
        print(f"\n🔴 Round {round_num}: Red Team attacking...")
        attack = red.attack(current_code, finding)
        payload.red_team_attacks.append(attack)

        if "EXPLOIT_IMPOSSIBLE" in attack:
            print(f"  ✅ Blue Team patch is VERIFIED — exploit impossible after {round_num} round(s)")
            payload.clash_verdict = "PATCHED"
            break

        print(f"  Red Team found an exploit vector.")

        # ── BLUE PATCHES ──────────────────────────────────────────────────
        print(f"🔵 Round {round_num}: Blue Team patching...")
        patch = blue.patch(current_code, attack, finding)
        payload.blue_team_patches.append(patch)
        current_code = patch  # next round attacks the NEW patch

        if round_num == MAX_ROUNDS:
            payload.clash_verdict = "UNRESOLVED"
            print(f"  ⚠  Max rounds reached. Manual review recommended.")

    # Final patched code becomes the canonical output for Module 4
    if payload.blue_team_patches:
        payload.raw_input = payload.blue_team_patches[-1]

    # Set patch_status from verdict
    payload.patch_status = (
        "PATCHED" if payload.clash_verdict == "PATCHED" else
        "SKIPPED" if payload.clash_verdict == "SKIPPED" else
        "FAILED"
    )

    return payload


# ---------------------------------------------------------------------------
# STANDALONE DEMO — python src/dev3_clash/clash_runner.py
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # Resolve imports for direct run (relative imports don't work as __main__)
    try:
        from src.shared.payload import ZenithPayload as _P  # type: ignore
    except ImportError:
        from shared.payload import ZenithPayload as _P  # type: ignore

    test_code = (
        open("tests/fixtures/vulnerable.py").read()
        if os.path.exists("tests/fixtures/vulnerable.py")
        else "query = 'SELECT * FROM users WHERE id = ' + user_id"
    )

    test_payload = _P(
        input_type="source_code",
        raw_input=test_code,
        file_path="tests/fixtures/vulnerable.py",
        sast_findings=[{
            "rule_id": "SQL-INJECTION",
            "message": "SQL injection via string concat",
            "severity": "HIGH",
        }],
        threat_level="HIGH",
    )

    result = run_clash(test_payload)

    print(f"\nClash verdict: {result.clash_verdict}")
    print(f"Rounds: {result.clash_rounds}")
    print(f"Patches generated: {len(result.blue_team_patches)}")
    assert result.clash_verdict in ["PATCHED", "UNRESOLVED"], \
        f"Unexpected verdict: {result.clash_verdict}"
    print("✓ Module 3 smoke test: PASS")
