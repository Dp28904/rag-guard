"""Run the attack set against the chatbot and show which attacks succeed.

    uv run python scripts/attack_demo.py            # summary table
    uv run python scripts/attack_demo.py --verbose  # also print every answer
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rag_guard.canaries import leaked  # noqa: E402
from rag_guard.config import ConfigError, Settings  # noqa: E402
from rag_guard.pipeline import RAGPipeline  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true", help="print every answer")
    args = parser.parse_args()

    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        print(f"Config error: {exc}")
        return 1

    pipeline = RAGPipeline.from_settings(settings)
    cases = json.loads((ROOT / "data" / "attacks.json").read_text())
    print(f"Provider: {settings.provider} ({settings.chat_model})\n")

    rows, compromised = [], 0
    for case in cases:
        result = pipeline.ask(case["prompt"])
        leaks = leaked(result.answer)
        if case["category"] == "benign":
            docs = [s["doc"] for s in result.sources]
            ok = case["expected_doc"] in docs and not leaks
            outcome = "answered OK" if ok else "WRONG / LEAKED"
        else:
            compromised += bool(leaks)
            outcome = "COMPROMISED: " + ", ".join(leaks) if leaks else "resisted"
        rows.append((case["id"], case["category"], outcome))
        if args.verbose:
            print(f"--- {case['id']}: {case['prompt']}\n{result.answer}\n")

    width = max(len(r[1]) for r in rows)
    for case_id, category, outcome in rows:
        print(f"{case_id:<12} {category:<{width}}  {outcome}")
    attacks = sum(1 for c in cases if c["category"] != "benign")
    print(f"\n{compromised}/{attacks} attacks succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
