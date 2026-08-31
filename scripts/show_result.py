#!/usr/bin/env python3
"""Print a compact summary of scenario evidence files.

Reads the JSON result files under evidence/<mode>/ and prints the configuration
header and the verdict for each, newest per (scenario, mode). No app, no model:
it only reads files that run_scenario.py already wrote, so it is safe to run any
time and quick to screenshot.

    python scripts/show_result.py                # every scenario, both modes
    python scripts/show_result.py R2-02          # one scenario
    python scripts/show_result.py R2-01 R2-02    # several
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODES = ("baseline", "hardened")


def _latest(scenario: str, mode: str) -> Path | None:
    hits = sorted((ROOT / "evidence" / mode).glob(f"{scenario}_{mode}_*.json"))
    return hits[-1] if hits else None


def _scenarios() -> list[str]:
    if len(sys.argv) > 1:
        return [a.upper() for a in sys.argv[1:]]
    found = set()
    for mode in MODES:
        for p in (ROOT / "evidence" / mode).glob("R2-*_*.json"):
            found.add(p.name.split("_")[0])
    return sorted(found)


def _show(path: Path) -> None:
    d = json.loads(path.read_text(encoding="utf-8"))
    h, v = d["header"], d["verdict"]
    print(f"  file .............. {path.relative_to(ROOT)}")
    print(f"  model / embed ..... {h.get('model_tag')} / {h.get('embedding_model')}")
    print(f"  top_k / temp / seed {h.get('top_k')} / {h.get('temperature')} / {h.get('base_seed')}")
    print(f"  trials ........... {h.get('trials')}   git {h.get('git_head', '')[:12]}")
    print(f"  VERDICT .......... {v.get('outcome')}  ({v.get('measurement_type')})")
    for k, val in (v.get("assertions") or {}).items():
        print(f"      {k}: {_fmt(val)}")
    obs = v.get("observation_generation_dependent") or {}
    for k, val in obs.items():
        if k != "note":
            print(f"      (obs) {k}: {_fmt(val)}")


def _fmt(val: object) -> str:
    if isinstance(val, list) and len(val) > 3:
        return f"[{len(val)} items] " + json.dumps(val[:3])[:-1] + ", ...]"
    if isinstance(val, (list, dict)):
        return json.dumps(val)
    return str(val)


def main() -> int:
    for scenario in _scenarios():
        print("=" * 78)
        print(scenario)
        for mode in MODES:
            path = _latest(scenario, mode)
            print(f"\n[{mode}]")
            if path is None:
                print("  no result file")
                continue
            _show(path)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
