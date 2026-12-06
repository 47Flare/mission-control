"""Run Maily assistant-action tests with a separate Core candidate checkout.

Example (Linux):
  python -I tests/run_assistant_action_tests.py --core-path ../mcp-plugin-action-context

The suite uses disposable stores and fake email providers. Network connections
and child processes are blocked by Python audit hooks.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
MODULES = (
    "test_maily_assistant_actions",
    "test_maily_core_operations",
    "test_mail_stalwart_engine",
    "test_mail_authorization_revocation",
    "test_stalwart_write",
    "test_maily_action_context_integration",
    "test_maily_plugin",
)


def _arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-path", type=Path, default=os.environ.get(
        "MAILY_TEST_CORE_ROOT"), help="Core candidate checkout containing core/")
    return parser.parse_args()


def _block_external_effects(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "subprocess.Popen"}:
        raise OSError("External network/process effects are blocked in this synthetic suite")


def main():
    args = _arguments()
    if args.core_path is None:
        raise SystemExit("Pass --core-path to a Core candidate checkout.")
    core_root = args.core_path.resolve()
    if not (core_root / "core" / "__init__.py").is_file():
        raise SystemExit("--core-path must contain core/__init__.py")
    if not (ROOT / "maily" / "__init__.py").is_file():
        raise SystemExit("Maily package source is missing.")

    os.environ["FLAREBO_LAB"] = "1"
    # Keep Maily's own tests ahead of Core's same-named test modules; Core's
    # tests directory is an import fallback solely for the OAuth fixture.
    sys.path[:0] = [str(core_root), str(TESTS), str(core_root / "tests")]
    # This repository also contains a legacy top-level `core` package. Load
    # Maily from this source explicitly while resolving `core.*` to --core-path.
    spec = importlib.util.spec_from_file_location(
        "maily", ROOT / "maily" / "__init__.py",
        submodule_search_locations=[str(ROOT / "maily")])
    if spec is None or spec.loader is None:
        raise SystemExit("Could not load the candidate Maily package.")
    module = importlib.util.module_from_spec(spec)
    sys.modules["maily"] = module
    spec.loader.exec_module(module)
    # Import the provider module before test patch() calls so its symbols are
    # stable across unittest module ordering and isolated Python startup.
    importlib.import_module("maily.handlers.email_manager")

    sys.addaudithook(_block_external_effects)
    suite = unittest.TestSuite(
        unittest.defaultTestLoader.loadTestsFromName(name) for name in MODULES)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.testsRun and result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
