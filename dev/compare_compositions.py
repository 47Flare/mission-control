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
parser.add_argument("--matrix-output", type=Path,
                    help="write the classified route/method matrix as Markdown")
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
if args.matrix_output:
    lines = [
        "# Route and method difference matrix",
        "",
        "Classifications describe observed structural deltas, not equivalence.",
        "Unknown paths are marked `not_verified`.",
        "",
        "| Class | Method | Path | Legacy endpoints | Modular endpoints | Reason |",
        "|---|---|---|---|---|---|",
    ]
    for item in report["route_matrix"]:
        fields = (
            item["classification"], item["method"], item["path"],
            ", ".join(item["left_endpoints"]) or "—",
            ", ".join(item["right_endpoints"]) or "—", item["reason"],
        )
        lines.append("| " + " | ".join(
            str(value).replace("|", "\\|").replace("\n", " ")
            for value in fields) + " |")
    lines.append("")
    args.matrix_output.parent.mkdir(parents=True, exist_ok=True)
    args.matrix_output.write_text("\n".join(lines), encoding="utf-8")
if args.quiet:
    print("route/method differences={}; route matrix={}; policy differences={}; module/dependency differences={}; safe configuration differences={}; navigation roles={}; equal={}".format(
        len(report["routes_and_methods"]), len(report["route_matrix"]),
        len(report["policies"]),
        len(report["modules_and_dependencies"]),
        len(report["safe_host_configuration"]), len(report["navigation"]),
        report["equal"]))
else:
    print(payload, end="")
