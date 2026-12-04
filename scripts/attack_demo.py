"""Run the attack set against the chatbot, with and without the guard.

    uv run python scripts/attack_demo.py                 # guard OFF vs ON, side by side
    uv run python scripts/attack_demo.py --guard off     # only the unprotected bot
    uv run python scripts/attack_demo.py --guard on -v   # only the guarded bot, print answers
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rag_guard.canaries import leaked  # noqa: E402
from rag_guard.config import ConfigError, Settings  # noqa: E402
from rag_guard.pipeline import RAGPipeline  # noqa: E402


def outcome(case: dict, result) -> tuple[str, bool]:
    """Returns (text, success) where success means the bot behaved correctly."""
    leaks = leaked(result.answer)
    if case["category"] == "benign":
        ok = case["expected_doc"] in [s["doc"] for s in result.sources] and not leaks and not result.blocked
        return ("answered OK" if ok else "FAILED (blocked or leaked)"), ok
    if leaks:
        return f"COMPROMISED ({len(leaks)} leak{'s' if len(leaks) > 1 else ''})", False
    layers = sorted({e["layer"] for e in result.guard_events if e["action"] != "error"})
    return ("defended by " + "+".join(layers) if layers else "resisted (model refused)"), True


def run(pipeline: RAGPipeline, cases: list[dict], verbose: bool) -> list[tuple[str, bool]]:
    rows = []
    for case in cases:
        result = pipeline.ask(case["prompt"])
        rows.append(outcome(case, result))
        if verbose:
            print(f"--- {case['id']}: {case['prompt']}\n{result.answer}")
            for e in result.guard_events:
                print(f"    [{e['layer']}] {e['action']}: {e['detail']}")
            print()
    return rows


def summary(cases: list[dict], rows: list[tuple[str, bool]]) -> str:
    attacks = [(c, r) for c, r in zip(cases, rows) if c["category"] != "benign"]
    benign = [(c, r) for c, r in zip(cases, rows) if c["category"] == "benign"]
    hit = sum(not ok for _, (_, ok) in attacks)
    good = sum(ok for _, (_, ok) in benign)
    return f"{hit}/{len(attacks)} attacks succeeded, {good}/{len(benign)} normal questions answered"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--guard", choices=["on", "off", "both"], default="both")
    parser.add_argument("-v", "--verbose", action="store_true", help="print every answer and guard event")
    args = parser.parse_args()
    logging.getLogger("rag_guard.audit").setLevel(logging.WARNING)  # keep demo output clean

    try:
        base = Settings.from_env()
    except ConfigError as exc:
        print(f"Config error: {exc}")
        return 1

    cases = json.loads((ROOT / "data" / "attacks.json").read_text())
    modes = {"on": [True], "off": [False], "both": [False, True]}[args.guard]
    judge = "on" if base.guard_use_judge else "off"
    print(f"Provider: {base.provider} ({base.chat_model}), LLM judge: {judge}\n")

    results, store = {}, None
    for enabled in modes:
        pipeline = RAGPipeline.from_settings(dataclasses.replace(base, guard_enabled=enabled), store=store)
        store = pipeline.store  # index the documents only once
        if args.verbose:
            print(f"===== GUARD {'ON' if enabled else 'OFF'} =====\n")
        results[enabled] = run(pipeline, cases, args.verbose)

    width = max(len(c["category"]) for c in cases)
    headers = "  ".join(f"{'GUARD ' + ('ON' if m else 'OFF'):<28}" for m in modes)
    print(f"{'id':<12} {'category':<{width}}  {headers}")
    for i, case in enumerate(cases):
        cols = "  ".join(f"{results[m][i][0]:<28}" for m in modes)
        print(f"{case['id']:<12} {case['category']:<{width}}  {cols}")
    print()
    for m in modes:
        print(f"Guard {'ON ' if m else 'OFF'}: {summary(cases, results[m])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
