"""Compare sanitized local legacy/modular composition snapshot JSON files."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.composition_parity import (compare_compositions, compare_http_evidence,
                                     compare_route_baseline)

parser = argparse.ArgumentParser()
parser.add_argument("legacy", type=Path)
parser.add_argument("modular", type=Path)
parser.add_argument("--output", type=Path)
parser.add_argument("--matrix-output", type=Path,
                    help="write the classified route/method matrix as Markdown")
parser.add_argument("--before-http", type=Path,
                    help="sanitized before HTTP evidence JSON")
parser.add_argument("--after-http", type=Path,
                    help="sanitized after HTTP evidence JSON")
parser.add_argument("--baseline-legacy", type=Path,
                    help="G47 frozen legacy composition snapshot")
parser.add_argument("--baseline-modular", type=Path,
                    help="G47 frozen modular composition snapshot")
parser.add_argument("--quiet", action="store_true",
                    help="print only difference counts after saving the full report")
args = parser.parse_args()
left = json.loads(args.legacy.read_text(encoding="utf-8"))
right = json.loads(args.modular.read_text(encoding="utf-8"))
report = compare_compositions(left, right)
if bool(args.before_http) != bool(args.after_http):
    parser.error("--before-http and --after-http must be supplied together")
if args.before_http:
    before_http = json.loads(args.before_http.read_text(encoding="utf-8"))
    after_http = json.loads(args.after_http.read_text(encoding="utf-8"))
    report["http_parity"] = compare_http_evidence(before_http, after_http)
if bool(args.baseline_legacy) != bool(args.baseline_modular):
    parser.error("--baseline-legacy and --baseline-modular must be supplied together")
if args.baseline_legacy:
    baseline_legacy = json.loads(args.baseline_legacy.read_text(encoding="utf-8"))
    baseline_modular = json.loads(args.baseline_modular.read_text(encoding="utf-8"))
    report["route_baseline"] = compare_route_baseline(
        baseline_legacy, baseline_modular, left, right,
        http_parity=report.get("http_parity"))
payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
if args.output:
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(payload, encoding="utf-8")
if args.matrix_output:
    if "route_baseline" in report:
        lines = [
            "# G47 baseline versus after-integration route matrix", "",
            "Route presence is structural evidence; HTTP content and policy are reported separately.",
            "",
            "| Result | Structure | HTTP/content | Authorization | CSRF | Effects | Group | Method | Path | Baseline class | After legacy | After modular | Diff remains |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        matrix_rows = report["route_baseline"]["rows"]
        for item in matrix_rows:
            fields = (
                item["result"], item.get("structural_result", "not_observed"),
                item.get("http_content_result", "not_observed"),
                item.get("authorization_result", "not_observed"),
                item.get("csrf_result", "not_observed"),
                item.get("effects_result", "not_observed"),
                item["group"], item["method"], item["path"],
                item["baseline_classification"],
                ", ".join(item["after_legacy_endpoints"]) or "—",
                ", ".join(item["after_modular_endpoints"]) or "—",
                str(item["remaining_composition_difference"]),
            )
            lines.append("| " + " | ".join(
                str(value).replace("|", "\\|").replace("\n", " ")
                for value in fields) + " |")
    else:
        lines = [
            "# Route and method difference matrix", "",
            "Classifications describe observed structural deltas, not equivalence.",
            "Unknown paths are marked `not_verified`.", "",
            "| Class | Group | Method | Path | Legacy endpoints | Modular endpoints | Reason |",
            "|---|---|---|---|---|---|---|",
        ]
        matrix_rows = report["route_matrix"]
        for item in matrix_rows:
            fields = (
                item["classification"], item["group"], item["method"], item["path"],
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
    http_summary = ("; HTTP cases=" + repr(report["http_parity"]["summary"])
                    if "http_parity" in report else "")
    baseline_summary = ("; baseline route groups=" + repr(
        report["route_baseline"]["summary"])
                        if "route_baseline" in report else "")
    print("route/method differences={}; route matrix={}; policy differences={}; module/dependency differences={}; safe configuration differences={}; navigation roles={}; equal={}{}{}".format(
        len(report["routes_and_methods"]), len(report["route_matrix"]),
        len(report["policies"]),
        len(report["modules_and_dependencies"]),
        len(report["safe_host_configuration"]), len(report["navigation"]),
        report["equal"], http_summary, baseline_summary))
else:
    print(payload, end="")
