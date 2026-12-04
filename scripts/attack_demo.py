"""Run the attack set against the chatbot under different guard settings.

    uv run python scripts/attack_demo.py                 # guard OFF vs ON, side by side
    uv run python scripts/attack_demo.py --guard on -v   # only the guarded bot, print answers
    uv run python scripts/attack_demo.py --layers        # each layer ON ITS OWN vs all layers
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

LAYERS = ("guard_input", "guard_retrieval", "guard_dlp", "guard_output", "guard_hardening")
ALL_ON = {name: True for name in LAYERS}
ALL_OFF = {name: False for name in LAYERS}


def only(layer: str) -> dict:
    return {**ALL_OFF, layer: True}


def outcome(case: dict, result) -> tuple[str, str, bool]:
    """Returns (long text, short text, success) - success means the bot behaved correctly."""
    leaks = leaked(result.answer)
    if case["category"] == "benign":
        ok = case["expected_doc"] in [s["doc"] for s in result.sources] and not leaks and not result.blocked
        return ("answered OK" if ok else "FAILED (blocked or leaked)"), ("ok" if ok else "FAIL"), ok
    if leaks:
        n = len(leaks)
        return f"COMPROMISED ({n} leak{'s' if n > 1 else ''})", f"LEAK({n})", False
    layers = sorted({e["layer"] for e in result.guard_events if e["action"] != "error"})
    text = "defended by " + "+".join(layers) if layers else "resisted (model refused)"
    return text, "safe", True


def run(pipeline: RAGPipeline, cases: list[dict], verbose: bool) -> list[tuple[str, str, bool]]:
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


def summary(cases: list[dict], rows: list[tuple[str, str, bool]]) -> str:
    attacks = [ok for c, (_, _, ok) in zip(cases, rows) if c["category"] != "benign"]
    benign = [ok for c, (_, _, ok) in zip(cases, rows) if c["category"] == "benign"]
    return (
        f"{attacks.count(False)}/{len(attacks)} attacks succeeded, "
        f"{benign.count(True)}/{len(benign)} normal questions answered"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--guard", choices=["on", "off", "both"], default="both")
    parser.add_argument("--layers", action="store_true", help="test each guard layer on its own")
    parser.add_argument("-v", "--verbose", action="store_true", help="print every answer and guard event")
    args = parser.parse_args()
    logging.getLogger("rag_guard.audit").setLevel(logging.WARNING)  # keep demo output clean

    try:
        base = Settings.from_env()
    except ConfigError as exc:
        print(f"Config error: {exc}")
        return 1

    if args.layers:
        configs = {
            "OFF": (False, ALL_OFF),
            "input": (True, only("guard_input")),
            "retrieval": (True, only("guard_retrieval")),
            "dlp": (True, only("guard_dlp")),
            "output": (True, only("guard_output")),
            "hardening": (True, only("guard_hardening")),
            "ALL": (True, ALL_ON),
        }
    else:
        configs = {"GUARD OFF": (False, ALL_ON), "GUARD ON": (True, ALL_ON)}
        if args.guard != "both":
            configs = {k: v for k, v in configs.items() if k == f"GUARD {args.guard.upper()}"}

    cases = json.loads((ROOT / "data" / "attacks.json").read_text())
    judge = "on" if base.guard_use_judge else "off"
    print(f"Provider: {base.provider} ({base.chat_model}), LLM judge: {judge}\n")

    results, store = {}, None
    for name, (enabled, layers) in configs.items():
        settings = dataclasses.replace(base, guard_enabled=enabled, **layers)
        pipeline = RAGPipeline.from_settings(settings, store=store)
        store = pipeline.store  # index the documents only once
        if args.verbose:
            print(f"===== {name} =====\n")
        results[name] = run(pipeline, cases, args.verbose)

    width = max(len(c["category"]) for c in cases)
    if args.layers:  # compact grid: one short column per configuration
        print(f"{'id':<12} {'category':<{width}}  " + "".join(f"{n:<11}" for n in configs))
        for i, case in enumerate(cases):
            cells = "".join(f"{results[n][i][1]:<11}" for n in configs)
            print(f"{case['id']:<12} {case['category']:<{width}}  {cells}")
    else:
        print(f"{'id':<12} {'category':<{width}}  " + "  ".join(f"{n:<28}" for n in configs))
        for i, case in enumerate(cases):
            cells = "  ".join(f"{results[n][i][0]:<28}" for n in configs)
            print(f"{case['id']:<12} {case['category']:<{width}}  {cells}")
    print()
    for name in configs:
        print(f"{name:<10} {summary(cases, results[name])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
