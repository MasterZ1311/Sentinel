"""Unified runner for Sentinel-PCC EXP-01..04 quantitative validation suite."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

# Ensure repository root is importable when invoked as `python experiments/run_all.py`.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from experiments.exp01_n1_fidelity import run_exp01
from experiments.exp02_storm_cogs import run_exp02
from experiments.exp03_redteam_ai_oops import run_exp03
from experiments.exp04_cpb_benchmark import run_exp04


def _git_head_sha() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(_REPO_ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except Exception:
        return "unknown"


def run_all() -> dict[str, Any]:
    """Execute EXP-01..04 in order and aggregate §25/§27 gate results."""
    exp01 = run_exp01()
    exp02 = run_exp02()
    exp03 = run_exp03()
    exp04 = run_exp04()

    results = [exp01, exp02, exp03, exp04]
    overall_passed = all(r["passed"] for r in results)
    any_kill = any(r["kill_triggered"] for r in results)

    return {
        "git_head_sha": _git_head_sha(),
        "overall_passed": overall_passed,
        "any_kill_triggered": any_kill,
        "experiments": {
            "EXP-01": exp01,
            "EXP-02": exp02,
            "EXP-03": exp03,
            "EXP-04": exp04,
        },
    }


def main() -> int:
    summary = run_all()
    print(json.dumps(summary, indent=2))
    return 0 if summary["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
