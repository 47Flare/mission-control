"""Build the G56 integration inventory from Git blobs and current file bytes."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
BASE = "29c5b5cd7a100f9d0bd5f4c3baf8270f6589808b"
SOURCES = {
    "core/contracts.py": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
    "core/dashboard_preferences.py": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
    "core/legacy_modules/dashboard_preferences.py": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
    "core/legacy_modules/dashboard_preferences_store.py": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
    "tests/test_dashboard_preferences_port.py": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
    "tests/test_dashboard_preferences_store.py": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
    "docs/core/G56-NEXUS.md": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
    "tests/test_g56_preferences_concurrency.py": "673867ddb3a41173f3b8be5c7cb597dd27cd7de0",
    "docs/core/G56-AEGIS-REVIEW.md": "673867ddb3a41173f3b8be5c7cb597dd27cd7de0",
    "tests/test_g56_preferences_parity.py": "c2360673189b47a2655ae72035bce55d581f79aa",
    "docs/core/G56-PRISM.md": "c2360673189b47a2655ae72035bce55d581f79aa",
    "docs/core/G56-client-preferences-parity.json": "c2360673189b47a2655ae72035bce55d581f79aa",
    "core/dashboard.py": "a0b8e1fc7c4b8f1d14fd111f10127e50aab800f2",
    "core/dashboard_lab.py": "a0b8e1fc7c4b8f1d14fd111f10127e50aab800f2",
    "tests/test_g56_dashboard_preferences_store_wiring.py": "a0b8e1fc7c4b8f1d14fd111f10127e50aab800f2",
    "tests/test_g46_localization_http.py": "29c5b5cd7a100f9d0bd5f4c3baf8270f6589808b",
    "dev/build_g56_manifest.py": None,
    "docs/core/G56-I-REPORT.md": None,
    "docs/core/G56-integration-manifest.json": None,
    "docs/coordination/ACTIVE_MISSIONS.md": None,
    "docs/architecture/MIGRATION_PROGRESS.md": None,
    "docs/architecture/LEGACY_DECOMPOSITION.md": None,
}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classification(path: str) -> str:
    if path.startswith("tests/"):
        return "teste"
    if path.startswith("docs/"):
        return "documentação"
    if path.startswith("dev/"):
        return "ferramenta de inventário"
    return "contrato/composição/store"


def main() -> None:
    candidates = set(git("diff", "--name-only", BASE, "HEAD").decode().splitlines())
    candidates.update(git("ls-files", "--modified").decode().splitlines())
    candidates.update(git("ls-files", "--others", "--exclude-standard").decode().splitlines())
    candidates.discard("docs/core/G56-integration-manifest.json")
    candidates.discard("docs/core/G56-I-REPORT.md")
    entries = []
    for path in sorted(candidates):
        data = (ROOT / path).read_bytes()
        source = SOURCES.get(path)
        source_blob = None
        source_hash = None
        byte_identical = None
        if source:
            source_blob = git("rev-parse", f"{source}:{path}").decode().strip()
            source_hash = digest(git("show", f"{source}:{path}"))
            byte_identical = source_hash == digest(data)
        integrated_blob = git("hash-object", "--", path).decode().strip()
        entries.append({
            "path": path,
            "classification": classification(path),
            "source_commit": source,
            "source_git_blob": source_blob,
            "source_sha256": source_hash,
            "integrated_git_blob": integrated_blob,
            "integrated_sha256": digest(data),
            "byte_identical_to_source": byte_identical,
        })

    manifest = {
        "mission": "47Flare G56 — separação do armazenamento de preferências do Dashboard",
        "base_commit": BASE,
        "specialist_source_commits": {
            "nexus": "11ca01d2d4735915772cb94e354a8dc18be15d9c",
            "aegis": "673867ddb3a41173f3b8be5c7cb597dd27cd7de0",
            "prism": "c2360673189b47a2655ae72035bce55d581f79aa",
            "inter_composition": "a0b8e1fc7c4b8f1d14fd111f10127e50aab800f2",
        },
        "integrated_commits_before_manifest": [
            "a0b8e1fc7c4b8f1d14fd111f10127e50aab800f2",
            "4ed17bdc5c312848095cc2d056323044345d594d",
            "07de8f87bdba78a7c5aed53d5f530b422e52d4a4",
            "418e0a6839de4debbe86e9532376be04a2d9f2ce",
        ],
        "verification": {
            "runner": "dev/test.ps1 / dev/run_tests.py",
            "python": "3.12.14",
            "tests_run": 877,
            "passed": 860,
            "skipped": 17,
            "failed_or_errored": 0,
            "skips": [
                "10 Linux Engine/Filer tests: Linux-specific environment not used",
                "7 legacy Email tests: operational legacy operations remain disabled",
            ],
            "network_process_sqlite_guards": "G9.3 runner enabled; network and subprocess blocked; SQLite restricted to disposable runner root; ATTACH denied",
            "diff_check": "passed",
        },
        "design": {
            "storage_schema": "Existing dashboard_pins and dashboard_pin_preferences tables; unchanged, no migrations or DDL in the store",
            "default_host_store": "Transitional SQLite store supplied with clients.connect at the composition boundary",
            "replaceability": "Host may inject DashboardPreferencesStore or a complete DashboardPreferencesPort",
            "transaction": "BEGIN IMMEDIATE encloses explicit-empty marker, defaults and pin/unpin update",
            "scope": "Derived server-side from authenticated Core identity and current account/delegation context; caller-supplied HTTP scope is not accepted",
            "rollback": "SQLite transaction rollback on synthetic storage failure verified",
        },
        "limitations": [
            "Default storage still uses the legacy clients SQLite connection; persistence is injectable but not yet physically independent in the default composition.",
            "No data migration or schema migration was introduced.",
            "Linux-only Filer tests and disabled legacy Email tests remain unexecuted and are not counted as passing.",
            "No operational services, CTs, credentials or customer data were used; no publication or push occurred.",
            "Seth read-only audit of the frozen G56 commit is requested separately; this manifest does not represent an audit approval.",
        ],
        "files": entries,
    }
    target = ROOT / "docs/core/G56-integration-manifest.json"
    target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")
    print(f"Escritas {len(entries)} entradas em {target}")


if __name__ == "__main__":
    main()
