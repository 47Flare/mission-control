from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path


INHERITED_FAILURE = (
    "test_route_never_recreates_missing_revoked_or_mismatched_registry_resources"
)
BASELINE_FIXTURE_OLD = '''        resource = plugin_context.resources.register(account_id, service["id"],
            "financial-ledger", external_ref, {"ledger_scope": ledger_scope})
'''
BASELINE_FIXTURE_NEW = '''        # Mirror Core's owner-scoped Registry write contract in the old fixture.
        old_identity = (self.identity.role, self.identity.account_id)
        old_context = self.context
        self.identity.role = "client"
        self.identity.account_id = account_id
        self.context = ClientContext(account_id, account_id, False)
        try:
            resource = plugin_context.resources.register(account_id, service["id"],
                "financial-ledger", external_ref, {"ledger_scope": ledger_scope})
        finally:
            self.identity.role, self.identity.account_id = old_identity
            self.context = old_context
'''


def run_ui_suite(core: Path, tree: Path) -> tuple[int, str]:
    env = os.environ.copy()
    plugin_root = tree / "plugins"
    env["PYTHONPATH"] = os.pathsep.join(
        [str(core), str(tree), str(plugin_root), env.get("PYTHONPATH", "")]
    )
    proc = subprocess.run(
        [sys.executable, str(tree / "tests/accounting_manager/test_plugin_ui.py")],
        cwd=core,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    match = re.search(r"Ran (\d+) tests?", proc.stdout)
    if not match:
        raise RuntimeError(f"UI suite did not report a test count:\n{proc.stdout}")
    return int(match.group(1)), proc.stdout


def require_expected_ui_result(name: str, expected_count: int, output: str) -> None:
    match = re.search(r"Ran (\d+) tests?", output)
    failures = re.findall(r"^FAIL: ([^\s(]+)", output, flags=re.MULTILINE)
    errors = re.findall(r"^ERROR: ([^\s(]+)", output, flags=re.MULTILINE)
    if not match or int(match.group(1)) != expected_count:
        raise AssertionError(f"{name}: expected {expected_count} tests; got {match.group(1) if match else 'none'}")
    if failures != [INHERITED_FAILURE] or errors:
        raise AssertionError(
            f"{name}: expected only inherited failure {INHERITED_FAILURE}; "
            f"failures={failures}, errors={errors}\n{output}"
        )
    if "resource_owner_account_required" in output:
        raise AssertionError(f"{name}: fixture/import error detected\n{output}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare Accounting UI against the pre-actions baseline.")
    parser.add_argument("--baseline-tree", type=Path, required=True)
    parser.add_argument("--candidate-tree", type=Path, required=True)
    parser.add_argument("--core-tree", type=Path, required=True)
    args = parser.parse_args()
    args.baseline_tree = args.baseline_tree.resolve()
    args.candidate_tree = args.candidate_tree.resolve()
    args.core_tree = args.core_tree.resolve()

    baseline_test = args.baseline_tree / "tests/accounting_manager/test_plugin_ui.py"
    baseline_bytes = baseline_test.read_bytes()
    baseline_source = baseline_bytes.decode("utf-8")
    if baseline_source.count(BASELINE_FIXTURE_OLD) != 1:
        raise RuntimeError("Pinned baseline fixture no longer matches the expected owner-scoped registration site")
    baseline_test.write_text(
        baseline_source.replace(BASELINE_FIXTURE_OLD, BASELINE_FIXTURE_NEW, 1),
        encoding="utf-8",
    )
    try:
        baseline_count, baseline_output = run_ui_suite(args.core_tree, args.baseline_tree)
    finally:
        baseline_test.write_bytes(baseline_bytes)
    candidate_count, candidate_output = run_ui_suite(args.core_tree, args.candidate_tree)
    require_expected_ui_result("baseline", 33, baseline_output)
    require_expected_ui_result("candidate", 42, candidate_output)
    if candidate_count - baseline_count != 9:
        raise AssertionError(f"Expected 9 candidate-only tests; got {candidate_count - baseline_count}")
    print(f"baseline: {baseline_count} tests; only inherited failure: {INHERITED_FAILURE}")
    print(f"candidate: {candidate_count} tests; same inherited failure; no new failures/errors")
    print("candidate adds 9 tests; assistant-action coverage runs separately as a required green suite")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
