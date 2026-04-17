"""
src/dev3_clash/__init__.py
Exposes the public API of Module 3 at the package level.
"""
from .clash_runner import run_clash
from .red_team import RedTeamAgent
from .blue_team import BlueTeamAgent

__all__ = ["run_clash", "RedTeamAgent", "BlueTeamAgent"]
