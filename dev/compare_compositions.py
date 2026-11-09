"""Compare sanitized local legacy/modular composition snapshot JSON files."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.composition_parity import compare_compositions

parser = argparse.ArgumentParser()
parser.add_argument("legacy", type=Path)
parser.add_argument("modular", type=Path)
parser.add_argument("--output", type=Path)
parser.add_argument("--quiet", action="store_true",
                    help="print only difference counts after saving the full report")
args = parser.parse_args()
left = json.loads(args.legacy.read_text(encoding="utf-8"))
right = json.loads(args.modular.read_text(encoding="utf-8"))
report = compare_compositions(left, right)
payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
if args.output:
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(payload, encoding="utf-8")
if args.quiet:
    print("route/method differences={}; policy differences={}; module/dependency differences={}; safe configuration differences={}; navigation roles={}; equal={}".format(
        len(report["routes_and_methods"]), len(report["policies"]),
        len(report["modules_and_dependencies"]),
        len(report["safe_host_configuration"]), len(report["navigation"]),
        report["equal"]))
else:
    print(payload, end="")
