"""Bounded source orchestration; scheduling and leases remain Core-owned."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import time
from urllib.parse import quote

from .models import Advisory, Vulnerability, canonical_json
from .sources.cisa_kev import CISAKEVSource
from .sources.cve_program import CVEProgramSource, linux_kernel_cna_details
from .sources.debian import DebianSecurityTrackerSource, iter_tracker_records
from .sources.debian_advisories import DebianAdvisoryListSource
from .sources.epss import FIRSTEPSSSource
from .sources.freebsd import FreeBSDSecurityAdvisorySource
from .sources.freebsd_vuxml import FreeBSDVuXMLSource
from .sources.apache_httpd import ApacheHTTPDAdvisorySource
from .sources.github_repo_advisories import GitHubRepositoryAdvisorySource
from .sources.nginx import NginxAdvisorySource
from .sources.http import FeedError
from .sources.nvd import NVDSource
from .sources.openssl import OpenSSLVulnerabilitySource
from .sources.openssh import OpenSSHSecuritySource
from .sources.proxmox import ProxmoxAdvisorySource
from .sources.ubuntu_osv import UbuntuOSVSource, cve_ids_from_osv
from .sources.ubuntu_usn import UbuntuUSNVEXSource


SOURCE_INTERVALS = {
    "nvd": timedelta(hours=2),
    "cisa-kev": timedelta(hours=6),
    "first-epss": timedelta(hours=24),
    "debian": timedelta(hours=24),
    "debian-dsa": timedelta(hours=24),
    "debian-dla": timedelta(hours=24),
    "ubuntu": timedelta(hours=24),
    "ubuntu-usn": timedelta(minutes=15),
    "cve-program": timedelta(hours=24),
    "freebsd": timedelta(hours=24),
    "freebsd-vuxml": timedelta(hours=24),
    "nginx": timedelta(hours=24),
    "apache-httpd": timedelta(hours=24),
    "caddy": timedelta(hours=24),
    "opnsense": timedelta(hours=24),
    "stalwart": timedelta(hours=24),
    "openssl": timedelta(hours=24),
    "openssh": timedelta(hours=24),
    "php": timedelta(hours=24),
    "mariadb": timedelta(hours=24),
    "linux-kernel": timedelta(hours=24),
    "proxmox-ve": timedelta(hours=24),
}
MAX_SOURCE_RECORDS = 10_000
NVD_BACKFILL_EPOCH = datetime(1999, 1, 1, tzinfo=timezone.utc)
NVD_WINDOW = timedelta(days=120)
NVD_LIVE_OVERLAP = timedelta(hours=2)


def _parse_utc(value, fallback):
    if not value:
        return fallback
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return fallback


class SecurityWatcherSyncService:
    def __init__(self, *, repository, configuration, sources=None,
                 clock=lambda: datetime.now(timezone.utc)):
        self.repository = repository
        self.configuration = configuration
        if sources is None:
            cve_program_source = CVEProgramSource()
            self.sources = {
                "nvd": NVDSource(),
                "cve-program": cve_program_source,
                "cisa-kev": CISAKEVSource(),
                "first-epss": FIRSTEPSSSource(),
                "debian": DebianSecurityTrackerSource(),
                "debian-dsa": DebianAdvisoryListSource(),
                "debian-dla": DebianAdvisoryListSource(),
                "ubuntu": UbuntuOSVSource(),
                "ubuntu-usn": UbuntuUSNVEXSource(),
                "freebsd": FreeBSDSecurityAdvisorySource(),
                "freebsd-vuxml": FreeBSDVuXMLSource(),
                "nginx": NginxAdvisorySource(),
                "apache-httpd": ApacheHTTPDAdvisorySource(),
                "caddy": GitHubRepositoryAdvisorySource("caddy"),
                "opnsense": GitHubRepositoryAdvisorySource("opnsense"),
                "stalwart": GitHubRepositoryAdvisorySource("stalwart"),
                "openssl": OpenSSLVulnerabilitySource(),
                "openssh": OpenSSHSecuritySource(),
                "php": GitHubRepositoryAdvisorySource("php"),
                "mariadb": GitHubRepositoryAdvisorySource("mariadb"),
                # The worker task reads CVE Program records through the same safe
                # client; the alias ensures its cursor/health state is loaded.
                "linux-kernel": cve_program_source,
                "proxmox-ve": ProxmoxAdvisorySource(),
            }
        else:
            self.sources = sources
        self.clock = clock

    def _setting(self, key, default=None, *, secret=False):
        getter = getattr(self.configuration, "get_secret" if secret else "get", None)
        if not callable(getter):
            return default
        try:
            value = getter(f"security-watcher.{key}")
        except Exception:
            return default
        return default if value is None else value

    def sync_due_sources(self):
        now = self.clock().astimezone(timezone.utc)
        ids = tuple(self.sources)
        states = self.repository.source_sync_states(ids)
        auto_sync = self._setting("auto_sync", True) is not False
        due_sources = []
        for source_id, interval in SOURCE_INTERVALS.items():
            state = states.get(source_id, {})
            forced = bool(state.get("force_requested_at"))
            last_success = _parse_utc(state.get("last_success_at"), None)
            health = self.repository.source_health_for(source_id) or {}
            last_attempt = _parse_utc(health.get("checked_at"), None)
            if health.get("status") == "failed" and last_attempt and now - last_attempt < timedelta(minutes=15):
                continue
            due = forced or (auto_sync and (last_success is None or now - last_success >= interval))
            if not due:
                continue
            due_sources.append((last_attempt or datetime.min.replace(tzinfo=timezone.utc), source_id))
        # One bounded source operation per worker invocation keeps each run
        # inside the Core lease/timeout and gives every due source a fair turn.
        if not due_sources:
            return {}
        _attempt, source_id = min(due_sources)
        return {source_id: self._run_source(source_id, now)}

    def _run_source(self, source_id, now):
        started = time.monotonic()
        self.repository.record_source_start(source_id, started_at=now.isoformat().replace("+00:00", "Z"))
        seen = changed = 0
        next_cursor = None
        try:
            handler = getattr(self, f"_sync_{source_id.replace('-', '_')}")
            seen, changed, next_cursor = handler(now)
            status = "healthy"
            error_code = None
        except FeedError as exc:
            status = "failed"
            error_code = exc.code[:80]
            seen = getattr(exc, "records_seen", 0)
            changed = getattr(exc, "records_changed", 0)
            next_cursor = getattr(exc, "cursor", None)
        except Exception:
            # Do not persist an exception message: feed data and configuration are
            # untrusted and may contain private content or secret-bearing URLs.
            status = "failed"
            error_code = "source_processing_failed"
        continue_requested = bool(
            status == "healthy" and next_cursor
            and ((source_id == "nvd" and (next_cursor.startswith('{"mode":"nvd-page"')
                                          or next_cursor.startswith('{"mode":"nvd-backfill"')
                                          or next_cursor.startswith('{"mode":"nvd-catchup"')))
                 or (source_id == "cisa-kev" and next_cursor.startswith("kev:"))
                 or (source_id == "cve-program" and next_cursor.startswith("cve-delta:"))
                 or (source_id == "freebsd" and next_cursor != "0")
                 or (source_id == "nginx" and next_cursor != "0")
                 or (source_id == "apache-httpd" and next_cursor.startswith('{"mode":"queue"'))
                 or (source_id in {"caddy", "opnsense", "stalwart", "php", "mariadb"} and next_cursor != "0")
                 or (source_id == "proxmox-ve" and next_cursor != "0")
                 or (source_id in {"debian-dsa", "debian-dla"} and next_cursor != "0")
                 or (source_id == "ubuntu-usn" and next_cursor.startswith('{"mode":"queue"'))
                 or (source_id == "freebsd-vuxml" and next_cursor.startswith('{"mode":"queue"'))
                 or (source_id == "linux-kernel" and next_cursor.startswith("linux-cna-more:"))
                 or (source_id == "openssl" and next_cursor.startswith('{"mode":"backfill"'))
                 or (source_id in {"first-epss", "ubuntu"}
                     and next_cursor != "0"))
        )
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        self.repository.record_source_result(
            source_id, status=status, duration_ms=duration_ms,
            records_seen=seen, records_changed=changed, error_code=error_code,
            cursor=next_cursor,
            continue_requested=continue_requested,
            finished_at=self.clock().astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        return {"status": status, "records_seen": seen,
                "records_changed": changed, "error_code": error_code}

    def _sync_nvd(self, now):
        state = self.repository.source_sync_states(("nvd",)).get("nvd", {})
        cursor = state.get("cursor")
        page = None
        live_cursor = None
        if isinstance(cursor, str) and cursor.startswith("{"):
            try:
                candidate = json.loads(cursor)
                if isinstance(candidate, dict) and candidate.get("mode") in {
                        "nvd-page", "nvd-backfill", "nvd-catchup"}:
                    page = candidate
            except (TypeError, ValueError):
                page = None
        elif isinstance(cursor, str) and cursor.startswith("nvd-live:"):
            live_cursor = cursor.partition(":")[2]
        end = now.replace(microsecond=0)
        if page:
            start = _parse_utc(page.get("start"), end - timedelta(days=120))
            end = _parse_utc(page.get("end"), end)
            start_index = page.get("start_index", 0)
            mode = page.get("mode")
        elif live_cursor is not None:
            prior = _parse_utc(live_cursor, end - NVD_WINDOW)
            start = max(prior - NVD_LIVE_OVERLAP, end - NVD_WINDOW)
            start_index = 0
            mode = "nvd-page"
            catchup_start = catchup_until = None
        else:
            # Walk complete NVD history in API-compliant windows before deltas.
            start = NVD_BACKFILL_EPOCH
            end = min(start + NVD_WINDOW, now.replace(microsecond=0))
            start_index = 0
            mode = "nvd-backfill"
            catchup_start = now.replace(microsecond=0)
            catchup_until = None
        if page:
            catchup_start = _parse_utc(page.get("catchup_start"),
                start if mode == "nvd-catchup" else NVD_BACKFILL_EPOCH)
            catchup_until = (_parse_utc(page.get("catchup_until"), end)
                if mode == "nvd-catchup" else None)
        if (type(start_index) is not int or start_index < 0 or start >= end
                or end - start > NVD_WINDOW):
            raise ValueError("nvd_sync_cursor_invalid")
        api_key = self._setting("nvd_api_key", secret=True)
        cpe_products = self.repository.product_identifier_map()
        seen = changed = 0
        fetch_page = (self.sources["nvd"].fetch_published_page if mode == "nvd-backfill"
                      else self.sources["nvd"].fetch_modified_page)
        records, total = fetch_page(start, end, start_index=start_index, api_key=api_key)
        if start_index > total or (start_index < total and not records):
            raise FeedError("nvd", "nvd_pagination_no_progress")
        for vuln, normalized in records:
            seen += 1
            raw = {"cve_id": vuln.cve_id, "source_modified_at": vuln.source_modified_at,
                   "normalized": normalized}
            self.repository.upsert_vulnerability(
                vuln, source_id="nvd", source_key=vuln.cve_id, raw=raw,
                normalized=normalized, source_published_at=vuln.disclosed_at,
                source_modified_at=vuln.source_modified_at,
            )
            for item in normalized.get("cvss", []):
                self.repository.save_score(
                    vuln.cve_id, source_id="nvd", kind="CVSS",
                    score_date=(vuln.source_modified_at or now.date().isoformat())[:10],
                    score=item.get("score"),
                    severity=item.get("severity"),
                    version=f"{str(item.get('source') or 'unknown')[:64]}:{str(item.get('version') or '')[:20]}",
                    vector=item.get("vector"), raw=item,
                )
            for product_id, cpe in self._nvd_product_matches(normalized.get("cpe_matches", []), cpe_products):
                self.repository.save_affected_assertion(
                    cve_id=vuln.cve_id, source_id="nvd",
                    source_key=str(cpe.get("criteria", vuln.cve_id)),
                    package_ecosystem=None, package_name=None,
                    release_name=cpe.get("criteria"), status="affected",
                    introduced=cpe.get("versionStartIncluding"),
                    start_excluding=cpe.get("versionStartExcluding"),
                    last_affected=cpe.get("versionEndIncluding"),
                    end_excluding=cpe.get("versionEndExcluding"),
                    claim=cpe, product_id=product_id,
                )
            changed += 1
        next_index = start_index + len(records)
        if records and next_index < total:
            next_cursor = json.dumps({"mode": mode, "start": start.isoformat().replace("+00:00", "Z"),
                "end": end.isoformat().replace("+00:00", "Z"), "start_index": next_index,
                **({"catchup_start": catchup_start.isoformat().replace("+00:00", "Z")}
                   if mode in {"nvd-backfill", "nvd-catchup"} else {}),
                **({"catchup_until": catchup_until.isoformat().replace("+00:00", "Z")}
                   if mode == "nvd-catchup" else {})}, separators=(",", ":"))
        elif mode == "nvd-backfill" and end < now.replace(microsecond=0) - NVD_LIVE_OVERLAP:
            next_start = end
            next_end = min(next_start + NVD_WINDOW, now.replace(microsecond=0))
            next_cursor = json.dumps({"mode": "nvd-backfill",
                "start": next_start.isoformat().replace("+00:00", "Z"),
                "end": next_end.isoformat().replace("+00:00", "Z"), "start_index": 0,
                "catchup_start": catchup_start.isoformat().replace("+00:00", "Z")}, separators=(",", ":"))
        elif mode == "nvd-backfill":
            # Reconcile modifications made while the publication-date sweep was
            # running before recording the live watermark. This catches old CVEs
            # whose CPE/CVSS or CNA record changed during a long bootstrap.
            catchup_until = now.replace(microsecond=0)
            next_start = catchup_start
            if next_start < catchup_until:
                next_end = min(next_start + NVD_WINDOW, catchup_until)
                next_cursor = json.dumps({"mode": "nvd-catchup",
                    "start": next_start.isoformat().replace("+00:00", "Z"),
                    "end": next_end.isoformat().replace("+00:00", "Z"), "start_index": 0,
                    "catchup_start": catchup_start.isoformat().replace("+00:00", "Z"),
                    "catchup_until": catchup_until.isoformat().replace("+00:00", "Z")}, separators=(",", ":"))
            else:
                next_cursor = "nvd-live:" + catchup_until.isoformat().replace("+00:00", "Z")
        elif mode == "nvd-catchup" and end < catchup_until:
            next_start = end
            next_end = min(next_start + NVD_WINDOW, catchup_until)
            next_cursor = json.dumps({"mode": "nvd-catchup",
                "start": next_start.isoformat().replace("+00:00", "Z"),
                "end": next_end.isoformat().replace("+00:00", "Z"), "start_index": 0,
                "catchup_start": catchup_start.isoformat().replace("+00:00", "Z"),
                "catchup_until": catchup_until.isoformat().replace("+00:00", "Z")}, separators=(",", ":"))
        elif mode == "nvd-catchup":
            next_cursor = "nvd-live:" + catchup_until.isoformat().replace("+00:00", "Z")
        else:
            next_cursor = "nvd-live:" + end.isoformat().replace("+00:00", "Z")
        return seen, changed, next_cursor

    @staticmethod
    def _nvd_product_matches(configurations, product_map):
        matches = {}
        for cpe in configurations if isinstance(configurations, list) else ():
            if not isinstance(cpe, dict) or cpe.get("vulnerable") is not True:
                continue
            criteria = cpe.get("criteria", "")
            parts = criteria.split(":") if isinstance(criteria, str) else []
            if len(parts) >= 6 and parts[0:2] == ["cpe", "2.3"] and parts[2] in {"a", "o", "h"}:
                product_id = product_map.get(f"{parts[3]}:{parts[4]}".casefold())
                if product_id:
                    matches[(product_id, criteria)] = (product_id, cpe)
        return tuple(matches.values())

    def _sync_cve_program(self, _now):
        state = self.repository.source_sync_states(("cve-program",)).get("cve-program", {})
        cursor = state.get("cursor") or ""
        watermark = ""
        if cursor.startswith("cve-delta:"):
            watermark = cursor.partition(":")[2]
        elif cursor.startswith("cve-delta-idle:"):
            watermark = cursor.partition(":")[2]
        pending = self.repository.cve_program_delta_pending(limit=8)
        scanned = queued = 0
        source = self.sources["cve-program"]
        if not pending:
            batch = []
            for cve_id, modified_at in source.iter_delta_changes(after_time=watermark or None):
                scanned += 1
                batch.append((cve_id, modified_at))
                if len(batch) >= 400:
                    queued += self.repository.enqueue_cve_program_candidates(batch)
                    batch.clear()
            if batch:
                queued += self.repository.enqueue_cve_program_candidates(batch)
            watermark = source.latest_delta_time or watermark
            pending = self.repository.cve_program_delta_pending(limit=8)
            if not pending:
                return scanned, queued, "cve-delta-idle:" + watermark if watermark else "0"
        seen = changed = 0
        for item in pending:
            cve_id = item["cve_id"]
            try:
                vulnerability, raw, normalized, _url = source.fetch(cve_id)
            except FeedError as exc:
                if exc.code in {"http_404", "not_modified"}:
                    self.repository.complete_cve_program_delta(cve_id)
                    seen += 1
                    continue
                raise
            seen += 1
            self.repository.upsert_vulnerability(
                vulnerability, source_id="cve-program", source_key=cve_id,
                raw=raw, normalized=normalized,
                source_published_at=vulnerability.disclosed_at,
                source_modified_at=vulnerability.source_modified_at,
            )
            self._upsert_linux_kernel_cna_advisory(raw, vulnerability)
            changed += 1
            self.repository.complete_cve_program_delta(cve_id)
        has_more = self.repository.cve_program_delta_count() > 0
        return scanned + seen, changed + queued, ("cve-delta:" if has_more else "cve-delta-idle:") + watermark

    def _sync_cisa_kev(self, _now):
        catalog = self.sources["cisa-kev"].fetch()
        seen = changed = 0
        entries = catalog["entries"]
        cursor = self.repository.source_sync_states(("cisa-kev",)).get("cisa-kev", {}).get("cursor")
        offset = 0
        if isinstance(cursor, str) and cursor.startswith("kev:"):
            try:
                _mode, catalog_version, raw_offset = cursor.split(":", 2)
                if catalog_version == str(catalog.get("catalog_version") or ""):
                    offset = max(0, min(len(entries), int(raw_offset)))
            except (TypeError, ValueError):
                offset = 0
        end = min(offset + MAX_SOURCE_RECORDS, len(entries))
        for item in entries[offset:end]:
            seen += 1
            self.repository.save_kev(item)
            advisory = Advisory(
                "cisa-kev", item["cve_id"],
                f"CISA KEV: {item['cve_id']}",
                summary=item.get("required_action") or "Vulnerability included in CISA KEV catalog.",
                url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                source_published_at=item.get("date_added"), cve_ids=(item["cve_id"],),
                raw=item.get("raw", {}),
            )
            self.repository.upsert_advisory(advisory)
            changed += 1
        has_more = end < len(entries)
        return seen, changed, (f"kev:{catalog.get('catalog_version') or ''}:{end}"
                               if has_more else catalog.get("catalog_version"))

    def _sync_first_epss(self, _now):
        state = self.repository.source_sync_states(("first-epss",)).get("first-epss", {})
        cursor = state.get("cursor") or ""
        ids = self.repository.vulnerability_ids_after(cursor, limit=200)
        if not ids:
            return 0, 0, "0"
        seen = changed = 0
        for offset in range(0, len(ids), 80):
            for item in self.sources["first-epss"].fetch_batch(ids[offset:offset + 80]):
                seen += 1
                self.repository.save_score(
                    item["cve_id"], source_id="first-epss", kind="EPSS",
                    score_date=item["score_date"], score=item["score"],
                    percentile=item["percentile"], version="1", raw=item["raw"],
                )
                changed += 1
        return seen, changed, ids[-1] if len(ids) == 200 else "0"

    def _sync_debian(self, _now):
        state = self.repository.source_sync_states(("debian",)).get("debian", {})
        try:
            tracked = {item["package_name"].casefold()
                       for item in self.repository.tracked_packages("debian")}
            product_ids = {package: self.repository.product_package_ids("debian", package)
                           for package in tracked}
            records = self.sources["debian"].iter_tracked_package_records(
                tracked, last_modified=state.get("cursor"))
            seen = changed = 0
            batch = []

            def flush_batch():
                nonlocal changed
                if batch:
                    self.repository.upsert_debian_batch(batch)
                    changed += len(batch)
                    batch.clear()

            for cve_id, package, record, package_data in records:
                seen += 1
                vuln = self._tracker_vulnerability(cve_id, record)
                title = f"Debian tracker: {package} — {cve_id}"
                advisory = Advisory(
                    "debian", f"{package}:{cve_id}", title,
                    summary=(record.get("description") or "")[:100_000],
                    url=f"https://security-tracker.debian.org/tracker/{cve_id}",
                    source_published_at=record.get("published"),
                    source_modified_at=record.get("last_modified"),
                    cve_ids=(cve_id,), raw={"cve_id": cve_id, "package": package,
                                            "package_data": package_data},
                )
                releases = package_data.get("releases", {})
                affected = []
                if isinstance(releases, dict):
                    for release, details in releases.items():
                        if not isinstance(details, dict):
                            continue
                        status = str(details.get("status", "unknown"))[:64]
                        for product_id in product_ids.get(package.casefold(), ()):
                            affected.append({
                                "product_id": product_id, "release_name": release,
                                "status": status,
                                "fixed_version": details.get("fixed_version")
                                if status == "resolved" else None,
                                "claim": details,
                            })
                batch.append({
                    "vulnerability": vuln, "advisory": advisory,
                    "package_name": package, "package_data": package_data,
                    "description": record.get("description"),
                    "source_modified_at": record.get("last_modified", record.get("modified")),
                    "affected": affected,
                })
                if len(batch) >= 200:
                    flush_batch()
            flush_batch()
        except FeedError as exc:
            if exc.code == "not_modified":
                return 0, 0, state.get("cursor")
            raise
        return seen, changed, records.last_modified or state.get("cursor")

    def _sync_debian_dsa(self, now):
        return self._sync_debian_advisory_list("debian-dsa", now)

    def _sync_debian_dla(self, now):
        return self._sync_debian_advisory_list("debian-dla", now)

    def _sync_debian_advisory_list(self, source_id, now):
        state = self.repository.source_sync_states((source_id,)).get(source_id, {})
        try:
            cursor = json.loads(state.get("cursor") or "{}")
        except (TypeError, ValueError):
            cursor = {}
        if not isinstance(cursor, dict):
            cursor = {}
        pending = self.repository.source_import_queue_count(source_id)
        seen = changed = 0
        if pending == 0:
            tracked = {item["package_name"].casefold()
                       for item in self.repository.tracked_packages("debian")}
            known_advisories = self.repository.source_advisory_external_keys(source_id)
            query_hash = sha256(canonical_json(sorted(tracked)).encode("utf-8")).hexdigest()
            validators_match = cursor.get("mode") == "complete" and cursor.get("query_hash") == query_hash
            records, etag, last_modified = self.sources[source_id].fetch(
                source_id, tracked, known_advisories=known_advisories,
                etag=cursor.get("etag") if validators_match else None,
                last_modified=cursor.get("last_modified") if validators_match else None)
            if records is None:
                return 0, 0, json.dumps({"mode": "complete", "etag": etag,
                    "last_modified": last_modified, "query_hash": query_hash}, separators=(",", ":"))
            staged = []
            for record in records:
                digest = sha256(canonical_json(record).encode("utf-8")).hexdigest()
                if not self.repository.advisory_observation_exists(
                        source_id, record["advisory_id"], digest):
                    staged.append(record)
            current_ids = {record["advisory_id"] for record in records}
            for missing_id in sorted(known_advisories - current_ids):
                missing = {"advisory_id": missing_id, "removed": True}
                digest = sha256(canonical_json(missing).encode("utf-8")).hexdigest()
                if not self.repository.advisory_observation_exists(source_id, missing_id, digest):
                    staged.append(missing)
            self.repository.stage_source_import_queue(source_id, staged,
                queued_at=now.isoformat().replace("+00:00", "Z"))
            cursor = {"mode": "queue", "etag": etag, "last_modified": last_modified,
                      "query_hash": query_hash}
            pending = len(staged)
            if pending == 0:
                cursor["mode"] = "complete"
                return len(records), 0, json.dumps(cursor, separators=(",", ":"))

        tracked_map = {}
        for item in self.repository.tracked_packages("debian"):
            tracked_map.setdefault(item["package_name"].casefold(), set()).add(item["product_id"])
        for queued in self.repository.source_import_queue_batch(source_id, limit=8):
            record = json.loads(queued["payload_json"])
            removed = record.get("removed") is True
            package = "" if removed else record["package"]
            cves = tuple(record.get("cve_ids", ()))
            fixed = record.get("fixed", [])
            external_key = record["advisory_id"]
            if source_id == "debian-dsa":
                # The structured list has no announcement-mail URL; link to
                # Debian's official index instead of inventing a message path.
                url = "https://www.debian.org/security/"
            else:
                url = "https://www.debian.org/lts/security/"
            fixes_text = "; ".join(f"{item['release']}: {item['fixed']}" for item in fixed)
            summary = f"Debian package: {package}. Fixed versions: {fixes_text or 'not specified by source'}."
            if removed:
                summary = "This advisory is no longer present in the official Debian snapshot."
            advisory = Advisory(source_id, external_key,
                f"{external_key}: {('Removed upstream' if removed else record['title'])}", summary=summary, url=url,
                disclosed_at=record.get("published_at"), source_published_at=record.get("published_at"),
                cve_ids=cves, raw=record)
            aid = self.repository.upsert_advisory(advisory, replace_cve_links=True)
            products = set() if removed else tracked_map.get(package.casefold(), set())
            previous_products = set(self.repository.advisory_product_ids(aid, source_id))
            for stale_product in previous_products - products:
                self.repository.save_affected_assertions(source_id=source_id,
                    product_id=stale_product, source_key_prefix=f"{external_key}:", assertions=[])
                self.repository.unlink_advisory_product(aid, stale_product, source_id)
            assertions_by_product = {product_id: [] for product_id in products}
            for product_id in products:
                self.repository.link_advisory_product(aid, product_id, source_id)
            for fix in fixed:
                for cve_id in cves:
                    for product_id in products:
                        assertions_by_product[product_id].append({
                            "cve_id": cve_id,
                            "source_key": f"{external_key}:{fix['release']}:{package}",
                            "package_ecosystem": "debian", "package_name": package,
                            "release_name": fix["release"], "status": "affected",
                            "fixed": fix["fixed"],
                            "claim": {"advisory_id": external_key, "package": package,
                                      "fixed_version": fix["fixed"], "release": fix["release"]}})
            for product_id, assertions in assertions_by_product.items():
                self.repository.save_affected_assertions(source_id=source_id,
                    product_id=product_id, source_key_prefix=f"{external_key}:",
                    assertions=assertions)
            self.repository.complete_source_import_queue_item(source_id,
                queued["external_key"], queued["payload_sha256"])
            seen += 1
            changed += 1
        remaining = self.repository.source_import_queue_count(source_id)
        cursor["mode"] = "queue" if remaining else "complete"
        return seen, changed, json.dumps(cursor, separators=(",", ":"))

    def _sync_freebsd(self, _now):
        state = self.repository.source_sync_states(("freebsd",)).get("freebsd", {})
        cursor = state.get("cursor") or "0"
        entries = self.sources["freebsd"].fetch_index()
        start = 0
        if cursor != "0":
            previous = next((index for index, item in enumerate(entries)
                             if item["advisory_id"] == cursor), None)
            if previous is not None:
                start = previous + 1
        selected = entries[start:start + 8]
        seen = changed = 0
        for entry in selected:
            item = self.sources["freebsd"].fetch_advisory(entry)
            announced = item.get("announced") or entry.get("date")
            raw = item.get("raw", {})
            normalized = {key: item.get(key) for key in
                          ("title", "summary", "announced", "cve_ids", "affected", "corrected")}
            for cve_id in item["cve_ids"]:
                vulnerability = Vulnerability(cve_id, disclosed_at=announced,
                                              source_modified_at=None, state="PUBLISHED")
                self.repository.upsert_vulnerability(
                    vulnerability, source_id="freebsd", source_key=item["advisory_id"],
                    raw=raw, normalized=normalized,
                    source_published_at=entry.get("date") or announced,
                )
            advisory = Advisory(
                "freebsd", item["advisory_id"], item["title"],
                summary=item["summary"], url=item["url"], disclosed_at=announced,
                source_published_at=entry.get("date") or announced,
                cve_ids=item["cve_ids"], raw=raw,
            )
            self.repository.upsert_advisory(advisory)
            self.repository.link_advisory_product(advisory.advisory_id, "freebsd", "freebsd")
            assertions = []
            for cve_id in item["cve_ids"]:
                for fixed in item["corrected"]:
                    assertions.append({"cve_id": cve_id,
                        "source_key": f"{item['advisory_id']}:{fixed['branch']}",
                        "package_ecosystem": None, "package_name": None,
                        "release_name": fixed["branch"], "status": "affected",
                        "fixed": fixed["fixed_version"],
                        "claim": {"corrected_at": fixed["corrected_at"],
                                  "affected": item["affected"]}})
            self.repository.save_affected_assertions(source_id="freebsd", product_id="freebsd",
                source_key_prefix=f"{item['advisory_id']}:", assertions=assertions)
            seen += 1
            changed += 1
        next_index = start + len(selected)
        next_cursor = selected[-1]["advisory_id"] if selected and next_index < len(entries) else "0"
        return seen, changed, next_cursor

    def _sync_freebsd_vuxml(self, now):
        source_id = "freebsd-vuxml"
        state = self.repository.source_sync_states((source_id,)).get(source_id, {})
        try:
            cursor = json.loads(state.get("cursor") or "{}")
        except (TypeError, ValueError):
            cursor = {}
        if not isinstance(cursor, dict):
            cursor = {}
        pending = self.repository.source_import_queue_count(source_id)
        seen = changed = 0
        if pending == 0:
            known_ids = self.repository.source_advisory_external_keys(source_id)
            rows, etag, last_modified = self.sources[source_id].fetch(
                etag=cursor.get("etag") if cursor.get("mode") == "complete" else None,
                last_modified=cursor.get("last_modified") if cursor.get("mode") == "complete" else None)
            if rows is None:
                return 0, 0, json.dumps({"mode": "complete", "etag": etag,
                    "last_modified": last_modified}, separators=(",", ":"))
            row_ids = {row["advisory_id"] for row in rows}
            staged = []
            for row in rows:
                digest = sha256(canonical_json(row).encode("utf-8")).hexdigest()
                if not self.repository.advisory_observation_exists(source_id,
                        row["advisory_id"], digest):
                    staged.append(row)
            for missing_id in sorted(known_ids - row_ids):
                missing = {"advisory_id": missing_id, "removed": True}
                digest = sha256(canonical_json(missing).encode("utf-8")).hexdigest()
                if not self.repository.advisory_observation_exists(source_id, missing_id, digest):
                    staged.append(missing)
            self.repository.stage_source_import_queue(source_id, staged,
                queued_at=now.isoformat().replace("+00:00", "Z"))
            cursor = {"mode": "queue", "etag": etag, "last_modified": last_modified}
            if not staged:
                cursor["mode"] = "complete"
                return len(rows), 0, json.dumps(cursor, separators=(",", ":"))

        batch = self.repository.source_import_queue_batch(source_id, limit=100)
        for queued in batch:
            row = json.loads(queued["payload_json"])
            removed = row.get("removed") is True
            external_key = row["advisory_id"]
            cves = tuple(row.get("cve_ids", ()))
            packages = [] if removed else row.get("packages", [])
            cancelled = row.get("cancelled") is True
            title = (f"[Removed upstream] {external_key}" if removed else
                     f"[Cancelled] {row['title']}" if cancelled else row["title"])
            advisory = Advisory(source_id, external_key, title,
                summary=("This VuXML entry was removed from the official snapshot." if removed
                         else row.get("summary", "")),
                url=f"https://vuxml.freebsd.org/freebsd/{external_key}.html",
                disclosed_at=row.get("discovery_date"),
                source_published_at=row.get("entry_date"),
                source_modified_at=row.get("modified_date"),
                cve_ids=cves, raw=row)
            aid = self.repository.upsert_advisory(advisory, replace_cve_links=True)
            desired_products = set() if removed else {"freebsd"}
            previous_products = set(self.repository.advisory_product_ids(aid, source_id))
            for stale_product in previous_products - desired_products:
                self.repository.save_affected_assertions(source_id=source_id,
                    product_id=stale_product, source_key_prefix=f"{external_key}:", assertions=[])
                self.repository.unlink_advisory_product(aid, stale_product, source_id)
            for product_id in desired_products:
                self.repository.link_advisory_product(aid, product_id, source_id)

            assertions = []
            can_map_cves_to_packages = len(cves) <= 1 or len(packages) <= 1
            if not removed and not cancelled and cves and can_map_cves_to_packages:
                prospective = sum(len(group.get("names", [])) * len(group.get("ranges", []))
                                  for group in packages) * len(cves)
                if prospective <= 5000:
                    for group_index, group in enumerate(packages):
                        for package_name in group.get("names", []):
                            for range_index, bounds in enumerate(group.get("ranges", [])):
                                normalized = {"introduced": None, "start_excluding": None,
                                    "last_affected": None, "end_excluding": None}
                                for bound in bounds:
                                    field = {"eq": "introduced", "ge": "introduced",
                                             "gt": "start_excluding", "le": "last_affected",
                                             "lt": "end_excluding"}.get(bound.get("operator"))
                                    if field:
                                        normalized[field] = bound.get("version")
                                    if bound.get("operator") == "eq":
                                        normalized["last_affected"] = bound.get("version")
                                suffix = sha256(canonical_json({"package": package_name,
                                    "group": group_index, "range": range_index,
                                    "bounds": bounds}).encode("utf-8")).hexdigest()[:20]
                                for cve_id in cves:
                                    assertions.append({"cve_id": cve_id,
                                        "source_key": f"{external_key}:{package_name}:{suffix}",
                                        "package_ecosystem": "freebsd-ports",
                                        "package_name": package_name, "release_name": "ports",
                                        "status": "affected", **normalized,
                                        "claim": {"vuxml_id": external_key, "bounds": bounds,
                                                  "cve_package_mapping": "single_cvE_or_single_package_group"}})
            if desired_products:
                self.repository.save_affected_assertions(source_id=source_id,
                    product_id="freebsd", source_key_prefix=f"{external_key}:",
                    assertions=assertions)
            self.repository.complete_source_import_queue_item(source_id,
                queued["external_key"], queued["payload_sha256"])
            seen += 1
            changed += 1
        cursor["mode"] = "queue" if self.repository.source_import_queue_count(source_id) else "complete"
        return seen, changed, json.dumps(cursor, separators=(",", ":"))

    def _sync_nginx(self, _now):
        state = self.repository.source_sync_states(("nginx",)).get("nginx", {})
        cursor = state.get("cursor") or "0"
        advisories = self.sources["nginx"].fetch_advisories()
        start = 0
        if cursor != "0":
            previous = next((index for index, item in enumerate(advisories)
                             if item["external_key"] == cursor), None)
            if previous is not None:
                start = previous + 1
        selected = advisories[start:start + 8]
        seen = changed = 0
        for item in selected:
            normalized = {key: item[key] for key in ("title", "summary", "cve_ids", "fixed", "affected")}
            for cve_id in item["cve_ids"]:
                self.repository.upsert_vulnerability(
                    Vulnerability(cve_id), source_id="nginx", source_key=item["external_key"],
                    raw=item["raw"], normalized=normalized,
                )
            advisory = Advisory(
                "nginx", item["external_key"], item["title"], summary=item["summary"],
                url="https://nginx.org/en/security_advisories.html",
                cve_ids=item["cve_ids"], raw=item["raw"],
            )
            self.repository.upsert_advisory(advisory)
            self.repository.link_advisory_product(advisory.advisory_id, "nginx", "nginx")
            assertions = []
            for cve_id in item["cve_ids"]:
                for claim_type in ("affected", "fixed"):
                    for version in item[claim_type]:
                        branch = version.get("branch")
                        assertions.append({"cve_id": cve_id,
                            "source_key": f"{item['external_key']}:{claim_type}:{branch or 'all'}",
                            "package_ecosystem": None, "package_name": None,
                            "release_name": branch, "status": "affected",
                            "introduced": version.get("introduced"), "fixed": version.get("fixed"),
                            "last_affected": version.get("last_affected"),
                            "claim": {"classification": claim_type, "text": item["summary"]}})
            self.repository.save_affected_assertions(source_id="nginx", product_id="nginx",
                source_key_prefix=f"{item['external_key']}:", assertions=assertions)
            seen += 1
            changed += 1
        next_index = start + len(selected)
        next_cursor = selected[-1]["external_key"] if selected and next_index < len(advisories) else "0"
        return seen, changed, next_cursor

    def _sync_apache_httpd(self, _now):
        source_id = "apache-httpd"
        state = self.repository.source_sync_states((source_id,)).get(source_id, {})
        cursor = state.get("cursor") or "0"
        try:
            saved = json.loads(cursor) if cursor.startswith("{") else {}
        except (TypeError, ValueError):
            saved = {}
        if not isinstance(saved, dict) or saved.get("mode") not in {None, "queue", "complete"}:
            raise ValueError("apache_httpd_sync_cursor_invalid")
        source = self.sources[source_id]
        conditional = saved.get("mode") in {"queue", "complete"}
        advisories = source.fetch_advisories(etag=saved.get("etag") if conditional else None,
            last_modified=saved.get("last_modified") if conditional else None)
        queue_now = _now.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        if advisories is not None and source.snapshot_sha256 != saved.get("snapshot_sha256"):
            snapshot_keys = {item["external_key"] for item in advisories}
            tombstones = [{"external_key": external_key, "source_status": "withdrawn",
                "withdrawn": True, "raw": {"state": "absent_from_official_snapshot"}}
                for external_key in sorted(
                    self.repository.source_advisory_active_external_keys(source_id) - snapshot_keys)]
            self.repository.replace_source_import_queue_snapshot(source_id,
                advisories + tombstones, queued_at=queue_now)
            saved = {"mode": "queue", "etag": source.etag,
                     "last_modified": source.last_modified,
                     "snapshot_sha256": source.snapshot_sha256}
        elif advisories is not None:
            if source.etag:
                saved["etag"] = source.etag
            if source.last_modified:
                saved["last_modified"] = source.last_modified
        saved["mode"] = "queue"
        if source.etag:
            saved["etag"] = source.etag
        if source.last_modified:
            saved["last_modified"] = source.last_modified
        if source.snapshot_sha256:
            saved["snapshot_sha256"] = source.snapshot_sha256
        # Persist the continuation before touching individual rows. If a batch
        # fails or the worker restarts, the durable queue resumes without a
        # full snapshot download or replacement of already completed records.
        self.repository.save_source_sync_cursor(source_id,
            json.dumps(saved, separators=(",", ":")))
        batch = self.repository.source_import_queue_batch(source_id, limit=8,
            not_before=queue_now)
        existing_keys = self.repository.source_advisory_external_keys(source_id)
        seen = changed = 0
        for queued in batch:
            item = json.loads(queued["payload_json"])
            source_status = item.get("source_status", "active")
            if source_status not in {"active", "unpublished", "withdrawn"}:
                raise ValueError("apache_httpd_source_status_invalid")
            if source_status != "active":
                external_key = item["external_key"]
                if external_key in existing_keys:
                    changed_now = self.repository.mark_advisory_inactive(source_id,
                        external_key, source_status=source_status,
                        raw=item.get("raw") or {"state": source_status})
                    if changed_now:
                        self.repository.save_affected_assertions(source_id=source_id,
                            product_id="apache-http-server",
                            source_key_prefix=f"{external_key}:", assertions=[])
                        changed += 1
                self.repository.complete_source_import_queue_item(source_id,
                    queued["external_key"], queued["payload_sha256"])
                seen += 1
                continue
            cve_id = item["external_key"]
            normalized = {key: item[key] for key in
                ("title", "summary", "cve_ids", "fixed", "affected")}
            normalized["vendor_severity"] = item.get("severity")
            normalized["source_modified_at"] = item.get("source_modified_at")
            self.repository.upsert_vulnerability(Vulnerability(cve_id,
                disclosed_at=item.get("published_at"),
                source_modified_at=item.get("source_modified_at")),
                source_id=source_id, source_key=item["external_key"],
                raw=item["raw"], normalized=normalized,
                source_published_at=item.get("published_at"),
                source_modified_at=item.get("source_modified_at"))
            advisory = Advisory(
                source_id, item["external_key"], item["title"], summary=item["summary"],
                url="https://httpd.apache.org/security/vulnerabilities-httpd.json",
                source_published_at=item.get("published_at"),
                source_modified_at=item.get("source_modified_at"),
                cve_ids=tuple(item["cve_ids"]), raw=item["raw"],
            )
            advisory_id = self.repository.upsert_advisory(advisory, replace_cve_links=True,
                vendor_severity=item.get("severity"), source_status="active")
            self.repository.link_advisory_product(advisory.advisory_id,
                "apache-http-server", source_id)
            assertions = []
            for cve_id in item["cve_ids"]:
                for claim_type in ("affected", "fixed"):
                    for index, version in enumerate(item[claim_type]):
                        branch = version.get("branch")
                        assertions.append({"cve_id": cve_id,
                            "source_key": f"{item['external_key']}:{claim_type}:{branch or 'all'}:{index}",
                            "package_ecosystem": None, "package_name": None,
                            "release_name": branch, "status": "affected",
                            "introduced": version.get("introduced"),
                            "start_excluding": version.get("start_excluding"),
                            "end_excluding": version.get("end_excluding"),
                            "fixed": version.get("fixed"),
                            "last_affected": version.get("last_affected"),
                            "claim": {"classification": claim_type,
                                      "version_record": version.get("raw"),
                                      "vendor_severity": item.get("severity")}})
            self.repository.save_affected_assertions(source_id="apache-httpd",
                product_id="apache-http-server", source_key_prefix=f"{item['external_key']}:",
                assertions=assertions)
            self.repository.complete_source_import_queue_item(source_id,
                queued["external_key"], queued["payload_sha256"])
            seen += 1
            changed += 1
        pending = self.repository.source_import_queue_count(source_id)
        saved["mode"] = "queue" if pending else "complete"
        if not saved.get("etag"):
            saved["etag"] = source.etag
        if not saved.get("last_modified"):
            saved["last_modified"] = source.last_modified
        if not saved.get("snapshot_sha256"):
            saved["snapshot_sha256"] = source.snapshot_sha256
        next_cursor = json.dumps(saved, separators=(",", ":"))
        return seen, changed, next_cursor

    def _sync_caddy(self, _now):
        return self._sync_github_repository_advisories("caddy")

    def _upsert_linux_kernel_cna_advisory(self, raw, vulnerability):
        details = linux_kernel_cna_details(raw)
        if details is None:
            return False
        advisory = Advisory("linux-kernel", details["cve_id"], details["title"],
            summary=details["summary"],
            url=f"https://www.cve.org/CVERecord?id={details['cve_id']}",
            source_published_at=details["published_at"] or vulnerability.disclosed_at,
            cve_ids=(details["cve_id"],),
            raw={"cna": "Linux", "affected": details["affected"]})
        self.repository.upsert_advisory(advisory)
        self.repository.link_advisory_product(advisory.advisory_id,
            "linux-kernel", "cve-program")
        return True

    def _sync_linux_kernel(self, _now):
        # The Linux CVE team announces assignments through lore; the network
        # runtime currently denies that archive. Use the same signed-off CNA
        # records in the official CVE List, restricted to existing NVD Linux
        # product matches. NVD history completion bounds the initial snapshot.
        nvd_cursor = self.repository.source_sync_states(("nvd",)).get("nvd", {}).get("cursor") or ""
        if not nvd_cursor.startswith("nvd-live:"):
            return 0, 0, "linux-cna-wait-nvd"
        cursor = self.repository.source_sync_states(("linux-kernel",)).get("linux-kernel", {}).get("cursor") or ""
        if cursor in {"", "0", "linux-cna-wait-nvd"}:
            after = ""
        elif cursor.startswith("linux-cna-done:") or cursor.startswith("linux-cna-more:"):
            after = cursor.partition(":")[2]
        else:
            raise ValueError("linux_kernel_cursor_invalid")
        candidate_ids = self.repository.linux_kernel_cve_ids_after(after, limit=9)
        selected = candidate_ids[:8]
        if not selected:
            return 0, 0, "linux-cna-done:" + after
        source = self.sources["cve-program"]
        seen = changed = 0
        for cve_id in selected:
            try:
                vulnerability, raw, normalized, _url = source.fetch(cve_id)
            except FeedError as exc:
                if exc.code != "http_404":
                    raise
                seen += 1
                continue
            self.repository.upsert_vulnerability(
                vulnerability, source_id="cve-program", source_key=cve_id,
                raw=raw, normalized=normalized,
                source_published_at=vulnerability.disclosed_at,
                source_modified_at=vulnerability.source_modified_at)
            seen += 1
            changed += int(self._upsert_linux_kernel_cna_advisory(raw, vulnerability))
        next_after = selected[-1]
        next_cursor = ("linux-cna-more:" if len(candidate_ids) > len(selected)
                       else "linux-cna-done:") + next_after
        return seen, changed, next_cursor

    def _sync_php(self, _now):
        return self._sync_github_repository_advisories("php")

    def _sync_mariadb(self, _now):
        return self._sync_github_repository_advisories("mariadb")

    def _sync_proxmox_ve(self, _now):
        state = self.repository.source_sync_states(("proxmox-ve",)).get("proxmox-ve", {})
        cursor = state.get("cursor") or "0"
        try:
            saved = json.loads(cursor) if cursor.startswith("{") else {}
        except (TypeError, ValueError):
            saved = {}
        if (not isinstance(saved, dict) or type(saved.get("page", 1)) is not int
                or not isinstance(saved.get("after", ""), str)):
            raise ValueError("proxmox_cursor_invalid")
        page = saved.get("page", 1)
        after = saved.get("after", "")
        source = self.sources["proxmox-ve"]
        listing, next_page = source.fetch_listing(page)
        start = 0
        if after:
            previous = next((index for index, item in enumerate(listing)
                             if item["external_key"] == after), None)
            if previous is not None:
                start = previous + 1
        selected = listing[start:start + 8]
        seen = changed = 0
        for item in selected:
            seen += 1
            advisory = Advisory("proxmox-ve", item["external_key"], item["title"],
                summary=item["summary"], url=source.page_url(page),
                source_published_at=item["published_at"], cve_ids=item["cve_ids"],
                raw=item["raw"])
            self.repository.upsert_advisory(advisory)
            if item["product_match"]:
                self.repository.link_advisory_product(advisory.advisory_id, "proxmox-ve", "proxmox-ve")
            else:
                self.repository.unlink_advisory_product(advisory.advisory_id, "proxmox-ve", "proxmox-ve")
            for cve_id in item["cve_ids"]:
                self.repository.upsert_vulnerability(
                    Vulnerability(cve_id, disclosed_at=item["published_at"]),
                    source_id="proxmox-ve", source_key=item["external_key"],
                    raw=item["raw"], normalized={"advisory_id": item["external_key"],
                        "packages": item["packages"], "fixed": item["fixed"]},
                    source_published_at=item["published_at"])
            # A multi-CVE PSA does not state which fix belongs to which CVE.
            # Keep its package/version data in provenance without inventing CVE joins.
            assertions = []
            if len(item["cve_ids"]) == 1:
                cve_id = item["cve_ids"][0]
                for fixed in item["fixed"]:
                    if fixed["package"]:
                        assertions.append({"cve_id": cve_id,
                            "source_key": f"{item['external_key']}:fixed:{fixed['package']}",
                            "package_ecosystem": "generic", "package_name": fixed["package"],
                            "release_name": None, "status": "affected", "fixed": fixed["fixed"],
                            "claim": {"psa_id": item["external_key"], "revision": item["revision"]}})
            self.repository.save_affected_assertions(source_id="proxmox-ve",
                product_id="proxmox-ve", source_key_prefix=f"{item['external_key']}:fixed:",
                assertions=assertions)
            changed += 1
        next_index = start + len(selected)
        if selected and next_index < len(listing):
            next_cursor = json.dumps({"page": page, "after": selected[-1]["external_key"]},
                                     separators=(",", ":"))
        elif next_page:
            next_cursor = json.dumps({"page": next_page, "after": ""}, separators=(",", ":"))
        else:
            next_cursor = "0"
        return seen, changed, next_cursor

    def _sync_opnsense(self, _now):
        return self._sync_github_repository_advisories("opnsense")

    def _sync_stalwart(self, _now):
        return self._sync_github_repository_advisories("stalwart")

    def _sync_openssl(self, _now):
        state = self.repository.source_sync_states(("openssl",)).get("openssl", {})
        cursor = state.get("cursor") or "0"
        try:
            saved = json.loads(cursor) if cursor.startswith("{") else {}
        except (TypeError, ValueError):
            saved = {}
        if not isinstance(saved, dict) or saved.get("mode") not in {None, "backfill", "complete"}:
            raise ValueError("openssl_sync_cursor_invalid")
        source = self.sources["openssl"]
        conditional = saved.get("mode") == "complete"
        records = source.fetch_vulnerabilities(
            etag=saved.get("etag") if conditional else None,
            last_modified=saved.get("last_modified") if conditional else None)
        if records is None:
            return 0, 0, cursor
        after = saved.get("after", "") if saved.get("mode") == "backfill" else ""
        start = 0
        if after:
            previous = next((index for index, item in enumerate(records)
                             if item["cve_id"] == after), None)
            if previous is not None:
                start = previous + 1
        selected = records[start:start + 40]
        seen = changed = 0
        for item in selected:
            cve_id = item["cve_id"]
            normalized = {"title": item["title"], "summary": item["summary"],
                          "vendor_severity": item.get("severity"),
                          "affected": item["affected"], "affected_text": item["affected_text"]}
            self.repository.upsert_vulnerability(Vulnerability(cve_id), source_id="openssl",
                source_key=cve_id, raw=item["raw"], normalized=normalized,
                source_published_at=item.get("published_at"))
            advisory = Advisory("openssl", cve_id, item["title"], summary=item["summary"],
                url=f"https://www.openssl-library.org/news/vulnerabilities/#{cve_id}",
                source_published_at=item.get("published_at"), cve_ids=(cve_id,), raw=item["raw"])
            self.repository.upsert_advisory(advisory)
            self.repository.link_advisory_product(advisory.advisory_id, "openssl", "openssl")
            assertions = [{"cve_id": cve_id,
                "source_key": f"{cve_id}:affected:{claim['introduced']}:{claim['end_excluding']}",
                "package_ecosystem": None, "package_name": None, "release_name": None,
                "status": "affected", "introduced": claim["introduced"],
                "end_excluding": claim["end_excluding"],
                "claim": {"range": claim["raw"]}} for claim in item["affected"]]
            self.repository.save_affected_assertions(source_id="openssl", product_id="openssl",
                source_key_prefix=f"{cve_id}:", assertions=assertions)
            seen += 1
            changed += 1
        next_index = start + len(selected)
        if selected and next_index < len(records):
            next_cursor = json.dumps({"mode": "backfill", "after": selected[-1]["cve_id"]},
                                     separators=(",", ":"))
        else:
            next_cursor = json.dumps({"mode": "complete", "etag": source.etag,
                                      "last_modified": source.last_modified}, separators=(",", ":"))
        return seen, changed, next_cursor

    def _sync_openssh(self, _now):
        source_id = "openssh"
        state = self.repository.source_sync_states((source_id,)).get(source_id, {})
        cursor = state.get("cursor") or "0"
        try:
            saved = json.loads(cursor) if cursor.startswith("{") else {}
        except (TypeError, ValueError):
            saved = {}
        if not isinstance(saved, dict) or saved.get("mode") not in {None, "backfill", "complete"}:
            raise ValueError("openssh_sync_cursor_invalid")
        source = self.sources[source_id]
        conditional = saved.get("mode") == "complete"
        records = source.fetch_advisories(etag=saved.get("etag") if conditional else None,
                                          last_modified=saved.get("last_modified") if conditional else None)
        if records is None:
            return 0, 0, cursor
        start = 0
        after = saved.get("after", "") if saved.get("mode") == "backfill" else ""
        if after:
            previous = next((index for index, row in enumerate(records)
                             if row["external_key"] == after), None)
            if previous is not None:
                start = previous + 1
        selected = records[start:start + 40]
        seen = changed = 0
        for item in selected:
            cves = tuple(item["cve_ids"])
            raw = item["raw"]
            advisory = Advisory(source_id, item["external_key"], item["title"],
                summary=item["summary"],
                url="https://www.openssh.org/security.html",
                source_published_at=item["published_at"], cve_ids=cves, raw=raw)
            advisory_id = self.repository.upsert_advisory(advisory, replace_cve_links=True)
            for cve_id in cves:
                self.repository.upsert_vulnerability(Vulnerability(cve_id,
                    disclosed_at=item["published_at"]), source_id=source_id,
                    source_key=item["external_key"], raw=raw,
                    normalized={"component": item["component"], "title": item["title"],
                                "affected": item["affected"]},
                    source_published_at=item["published_at"])
            self.repository.link_advisory_product(advisory_id, "openssh", source_id)
            assertions = []
            if len(cves) == 1:
                for index, affected in enumerate(item["affected"]):
                    assertions.append({"cve_id": cves[0],
                        "source_key": f"{item['external_key']}:range:{index}",
                        "package_ecosystem": "openssh", "package_name": "openssh",
                        "release_name": item["component"], "status": "affected",
                        "fixed": item["fixed_versions"][0] if len(item["fixed_versions"]) == 1 else None,
                        "introduced": affected["introduced"],
                        "last_affected": affected["last_affected"],
                        "end_excluding": affected["end_excluding"],
                        "claim": {"vendor_range": affected["raw"],
                                  "fixed_version_text": item["fixed_versions"]}})
            self.repository.save_affected_assertions(source_id=source_id,
                product_id="openssh", source_key_prefix=f"{item['external_key']}:range:",
                assertions=assertions)
            seen += 1
            changed += 1
        next_index = start + len(selected)
        if selected and next_index < len(records):
            next_cursor = json.dumps({"mode": "backfill", "after": selected[-1]["external_key"]},
                                     separators=(",", ":"))
        else:
            next_cursor = json.dumps({"mode": "complete", "etag": source.etag,
                                      "last_modified": source.last_modified}, separators=(",", ":"))
        return seen, changed, next_cursor

    def _sync_github_repository_advisories(self, source_id):
        state = self.repository.source_sync_states((source_id,)).get(source_id, {})
        cursor = state.get("cursor") or "0"
        try:
            state_cursor = json.loads(cursor) if cursor != "0" else {}
        except (TypeError, ValueError):
            state_cursor = {}
        if (not isinstance(state_cursor, dict)
                or type(state_cursor.get("page", 1)) is not int
                or not isinstance(state_cursor.get("after", ""), str)):
            raise ValueError("github_advisory_cursor_invalid")
        page = state_cursor.get("page", 1)
        after = state_cursor.get("after", "")
        source = self.sources[source_id]
        listing, next_page = source.fetch_listing(page)
        start = 0
        if after:
            previous = next((index for index, item in enumerate(listing)
                             if item["id"] == after), None)
            if previous is not None:
                start = previous + 1
        selected = listing[start:start + 8]
        seen = changed = 0
        for summary in selected:
            item = source.fetch_advisory(summary["id"])
            published = item.get("published_at") or summary.get("published_at")
            raw = item["raw"]
            for cve_id in item["cve_ids"]:
                normalized = {"title": item["title"], "summary": item["summary"],
                              "vendor_severity": item.get("severity"),
                              "affected_version_text": item.get("affected_text"),
                              "fixed": item["fixed"], "product_id": source.catalog_product_id}
                self.repository.upsert_vulnerability(
                    Vulnerability(cve_id, disclosed_at=published, state="PUBLISHED"),
                    source_id=source_id, source_key=summary["id"], raw=raw,
                    normalized=normalized, source_published_at=published)
            advisory = Advisory(source_id, item["external_key"], item["title"],
                summary=item["summary"], url=item["raw"]["html_url"],
                source_published_at=published, cve_ids=item["cve_ids"], raw=raw)
            self.repository.upsert_advisory(advisory)
            self.repository.link_advisory_product(advisory.advisory_id,
                source.catalog_product_id, source_id)
            assertions = []
            for cve_id in item["cve_ids"]:
                for version in item["fixed"]:
                    branch = version.get("branch")
                    assertions.append({"cve_id": cve_id,
                        "source_key": f"{item['external_key']}:fixed:{branch or 'all'}",
                        "package_ecosystem": None, "package_name": None,
                        "release_name": branch, "status": "affected",
                        "fixed": version["fixed"],
                        "claim": {"affected_version_text": item.get("affected_text"),
                                  "vendor_severity": item.get("severity"),
                                  "repository": f"{source.owner}/{source.repo}"}})
            self.repository.save_affected_assertions(source_id=source_id,
                product_id=source.catalog_product_id, source_key_prefix=f"{item['external_key']}:",
                assertions=assertions)
            seen += 1
            changed += 1
        next_index = start + len(selected)
        if selected and next_index < len(listing):
            next_cursor = json.dumps({"page": page, "after": selected[-1]["id"]}, separators=(",", ":"))
        elif next_page:
            next_cursor = json.dumps({"page": next_page, "after": ""}, separators=(",", ":"))
        else:
            next_cursor = "0"
        return seen, changed, next_cursor

    def _sync_ubuntu_usn(self, now):
        source_id = "ubuntu-usn"
        state = self.repository.source_sync_states((source_id,)).get(source_id, {})
        try:
            cursor = json.loads(state.get("cursor") or "{}")
        except (TypeError, ValueError):
            cursor = {}
        if not isinstance(cursor, dict):
            cursor = {}
        queue_now = now.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        seen = changed = 0
        records, etag, last_modified = self.sources[source_id].fetch_feed(
            etag=cursor.get("etag"), last_modified=cursor.get("last_modified"))
        if records is not None:
            observed = self.repository.source_advisory_last_imported(source_id)
            refresh_before = now.astimezone(timezone.utc) - timedelta(hours=24)
            staged = []
            for row in records:
                last_seen = observed.get(row["advisory_id"])
                if last_seen is None:
                    staged.append(row)
                    continue
                try:
                    last_seen_at = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
                except (TypeError, ValueError):
                    staged.append(row)
                    continue
                if last_seen_at.tzinfo is None or last_seen_at.astimezone(timezone.utc) <= refresh_before:
                    staged.append(row)
            queued_keys = {row["external_key"] for row in self.repository.source_import_queue_batch(
                source_id, limit=100, ready_only=False)}
            staged = [row for row in staged if row["advisory_id"] not in queued_keys]
            # The RSS is newest-first; oldest-first queue order minimizes the
            # chance that a just-published VEX file temporarily blocks older items.
            staged.sort(key=lambda row: (row["source_published_at"], row["advisory_id"]))
            self.repository.stage_source_import_queue(source_id, staged,
                queued_at=queue_now)
            cursor.update({"mode": "complete", "etag": etag, "last_modified": last_modified})

        # The RSS is only a rolling recent window. Canonical's official Git tree
        # supplies a complete immutable index; only new or changed blobs are queued.
        fetch_index = getattr(self.sources[source_id], "fetch_index", None)
        if callable(fetch_index):
            index, _tree_etag, index_etag = fetch_index(etag=cursor.get("index_etag"))
            if index is not None:
                self.repository.stage_source_advisory_index(source_id, index["rows"],
                    queued_at=queue_now)
                cursor["tree_sha"] = index["tree_sha"]
            if index_etag:
                cursor["index_etag"] = index_etag

        deferred = 0
        batch = self.repository.source_import_queue_batch(source_id, limit=8,
            not_before=queue_now)
        for queued in batch:
            feed_record = json.loads(queued["payload_json"])
            try:
                if feed_record.get("blob_sha") is not None:
                    vex, raw_vex = self.sources[source_id].fetch_vex(
                        feed_record["advisory_id"], expected_sha=feed_record["blob_sha"])
                else:
                    vex, raw_vex = self.sources[source_id].fetch_vex(feed_record["advisory_id"])
            except FeedError as exc:
                if exc.code == "http_404":
                    deferred += 1
                    retry_at = (now + timedelta(minutes=15)).astimezone(timezone.utc)
                    self.repository.defer_source_import_queue_item(source_id,
                        queued["external_key"], queued["payload_sha256"],
                        available_at=retry_at.isoformat(timespec="seconds").replace("+00:00", "Z"))
                    continue
                raise
            external_key = feed_record["advisory_id"]
            cves = tuple(vex["cve_ids"])
            products = {"ubuntu"}
            package_versions = {}
            purl_values = {}
            package_notes = {}
            for statement in vex["statements"]:
                statement_cves = statement["cve_ids"]
                for package in statement["products"]:
                    package_name = package["package_name"]
                    release_name = package["release_name"]
                    package_products = set(self.repository.product_package_ids(
                        "ubuntu", package_name))
                    products.update(package_products)
                    if len(statement_cves) == 1:
                        key = (statement_cves[0], package_name, release_name)
                        package_versions.setdefault(key, set()).add(package["fixed_version"])
                        purl_values.setdefault(key, set()).add(package["purl"])
                        package_notes.setdefault(key, set()).add(statement["status_notes"])

            projections = {product_id: [] for product_id in products}
            for (cve_id, package_name, release_name), versions in package_versions.items():
                if len(versions) != 1:
                    continue
                fixed_version = next(iter(versions))
                assertion = {"cve_id": cve_id,
                    "source_key": f"{external_key}:fixed:{sha256(canonical_json([cve_id, package_name, release_name]).encode('utf-8')).hexdigest()[:24]}",
                    "package_ecosystem": "ubuntu", "package_name": package_name,
                    "release_name": release_name, "status": "affected", "fixed": fixed_version,
                    "claim": {"usn_id": external_key, "fixed_purls": sorted(purl_values[(cve_id, package_name, release_name)])[:50],
                              "status": "fixed", "status_notes": sorted(package_notes[(cve_id, package_name, release_name)])[:20]}}
                for product_id in self.repository.product_package_ids("ubuntu", package_name):
                    projections.setdefault(product_id, []).append(assertion)

            projection_warnings = []
            total_assertions = sum(len(rows) for rows in projections.values())
            if total_assertions > 5000:
                projection_warnings.append("claims_over_limit")
                projections = {product_id: [] for product_id in products}
            raw = {"feed": feed_record, "vex": raw_vex,
                   "projection_warnings": projection_warnings}
            advisory = Advisory(source_id, external_key, feed_record["title"],
                summary=vex["summary"] or feed_record["title"], url=feed_record["url"],
                source_published_at=feed_record["source_published_at"],
                source_modified_at=vex["source_modified_at"], cve_ids=cves, raw=raw)
            advisory_id = self.repository.upsert_advisory(advisory, replace_cve_links=True)
            for cve_id in cves:
                self.repository.upsert_vulnerability(
                    Vulnerability(cve_id, disclosed_at=feed_record["source_published_at"],
                                  source_modified_at=vex["source_modified_at"]),
                    source_id=source_id, source_key=external_key, raw=raw,
                    normalized={"usn_id": external_key, "summary": vex["summary"][:20_000]},
                    source_published_at=feed_record["source_published_at"])
            previous_products = set(self.repository.advisory_product_ids(advisory_id, source_id))
            for stale_product in previous_products - products:
                self.repository.save_affected_assertions(source_id=source_id,
                    product_id=stale_product, source_key_prefix=f"{external_key}:", assertions=[])
                self.repository.unlink_advisory_product(advisory_id, stale_product, source_id)
            for product_id in products:
                self.repository.link_advisory_product(advisory_id, product_id, source_id)
                self.repository.save_affected_assertions(source_id=source_id,
                    product_id=product_id, source_key_prefix=f"{external_key}:",
                    assertions=projections.get(product_id, []))
            self.repository.complete_source_import_queue_item(source_id,
                queued["external_key"], queued["payload_sha256"])
            seen += 1
            changed += 1

        ready_remaining = self.repository.source_import_queue_ready_count(
            source_id, not_before=queue_now)
        # A 404 can mean that Canonical has not published the VEX object yet.
        # Defer that queue row to the next source interval so it cannot spin the worker.
        cursor["mode"] = "queue" if ready_remaining else "complete"
        cursor_value = json.dumps(cursor, separators=(",", ":"))
        if deferred:
            raise FeedError(source_id, "vex_document_not_published", records_seen=seen,
                            records_changed=changed, cursor=cursor_value)
        return seen, changed, cursor_value

    def _sync_ubuntu(self, _now):
        packages = self.repository.tracked_packages("ubuntu")
        package_names = sorted({item["package_name"] for item in packages})
        releases_value = self._setting("ubuntu_releases", "22.04:LTS,24.04:LTS,26.04:LTS")
        releases = [part.strip() for part in str(releases_value).split(",") if part.strip()]
        source = self.sources["ubuntu"]
        queries = source.build_queries(package_names, releases)
        query_hash = sha256(canonical_json(queries).encode("utf-8")).hexdigest()
        cursor_value = self.repository.source_sync_states(("ubuntu",)).get("ubuntu", {}).get("cursor")
        try:
            state = json.loads(cursor_value) if cursor_value and cursor_value != "0" else {}
        except (TypeError, ValueError):
            state = {}
        if (not isinstance(state, dict) or state.get("mode") != "ubuntu-osv"
                or state.get("query_hash") != query_hash):
            state = {"mode": "ubuntu-osv", "query_hash": query_hash,
                     "query_offset": 0, "active": [], "pending": []}
        if not queries:
            return 0, 0, "0"

        pending = state.get("pending", [])
        active = state.get("active", [])
        if not isinstance(pending, list) or not isinstance(active, list):
            raise ValueError("ubuntu_osv_cursor_invalid")
        if not pending:
            descriptors = []
            if active:
                descriptors = active[:10]
                state["active"] = active[10:]
            else:
                offset = state.get("query_offset", 0)
                if type(offset) is not int or offset < 0:
                    raise ValueError("ubuntu_osv_cursor_invalid")
                if offset >= len(queries):
                    return 0, 0, "0"
                descriptors = [{"query": q, "page_token": None}
                               for q in queries[offset:offset + 10]]
                state["query_offset"] = offset + len(descriptors)
            response = source.query_batch([
                {**item["query"], **({"page_token": item["page_token"]}
                                     if item.get("page_token") else {})}
                for item in descriptors
            ])
            refs, next_pages = [], []
            for descriptor, result in zip(descriptors, response):
                for ref in result["vulns"]:
                    refs.append({"id": ref["id"]})
                if result.get("next_page_token"):
                    next_pages.append({"query": descriptor["query"],
                                       "page_token": result["next_page_token"]})
            state["active"] = next_pages + state.get("active", [])
            seen_ids = set()
            state["pending"] = [item for item in refs
                                 if not (item["id"] in seen_ids or seen_ids.add(item["id"]))]
            pending = state["pending"]

        batch, remaining = pending[:10], pending[10:]
        seen = changed = 0
        for reference in batch:
            try:
                record = source.fetch_vulnerability(reference["id"])
            except FeedError as exc:
                if exc.code == "http_404":
                    continue
                raise
            seen += 1
            changed += self._save_ubuntu_record(record)
        state["pending"] = remaining
        if not state["pending"] and not state["active"] and state.get("query_offset", 0) >= len(queries):
            next_cursor = "0"
        else:
            next_cursor = json.dumps(state, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return seen, changed, next_cursor

    def _save_ubuntu_record(self, record):
        cve_ids = cve_ids_from_osv(record)
        affected = record.get("affected", [])
        if not isinstance(affected, list):
            affected = []
        tracked_names = {item["package_name"].casefold()
                         for item in self.repository.tracked_packages("ubuntu")}
        relevant_affected = []
        for item in affected:
            if not isinstance(item, dict):
                continue
            package = item.get("package")
            if (not isinstance(package, dict) or not isinstance(package.get("name"), str)
                    or package["name"].casefold() not in tracked_names
                    or not str(package.get("ecosystem", "")).startswith("Ubuntu:")):
                continue
            reduced_ranges = []
            ranges = item.get("ranges", [])
            for range_item in (ranges[:30] if isinstance(ranges, list) else []):
                if not isinstance(range_item, dict):
                    continue
                events = range_item.get("events", [])
                reduced_ranges.append({"type": str(range_item.get("type", ""))[:40],
                                       "events": [{str(key)[:40]: str(value)[:255]
                                                   for key, value in event.items()
                                                   if key in {"introduced", "fixed", "last_affected"}}
                                                   for event in events[:50] if isinstance(event, dict)]
                                       if isinstance(events, list) else []})
            versions = item.get("versions", [])
            relevant_affected.append({
                "package": {"name": package["name"][:255],
                            "ecosystem": str(package.get("ecosystem", ""))[:80]},
                "ranges": reduced_ranges,
                "versions": [str(value)[:255] for value in versions[:200]
                             if isinstance(value, str)] if isinstance(versions, list) else [],
            })
            if len(relevant_affected) >= 100:
                break
        title = str(record.get("summary") or record.get("id") or "Ubuntu security notice")[:2048]
        notice_id = str(record.get("id") or "")
        if not notice_id:
            return 0
        normalized = {"osv_id": notice_id, "summary": str(record.get("summary") or "")[:20_000],
                      "details": str(record.get("details") or "")[:100_000],
                      "affected": relevant_affected}
        raw = {"id": notice_id,
               "aliases": [str(value)[:255] for value in record.get("aliases", [])[:50]
                           if isinstance(value, str)] if isinstance(record.get("aliases"), list) else [],
               "upstream": [str(value)[:255] for value in record.get("upstream", [])[:50]
                            if isinstance(value, str)] if isinstance(record.get("upstream"), list) else [],
               "published": record.get("published"), "modified": record.get("modified")}
        for cve_id in cve_ids:
            vulnerability = self._tracker_vulnerability(cve_id, record)
            self.repository.upsert_vulnerability(
                vulnerability, source_id="ubuntu", source_key=notice_id,
                raw=raw, normalized=normalized, source_published_at=record.get("published"),
                source_modified_at=record.get("modified"),
            )
        advisory = Advisory(
            "ubuntu", notice_id, title,
            summary=str(record.get("details") or record.get("summary") or "")[:100_000],
            url=f"https://osv.dev/vulnerability/{quote(notice_id, safe='')}",
            source_published_at=record.get("published"),
            source_modified_at=record.get("modified"), cve_ids=cve_ids, raw=raw,
        )
        self.repository.upsert_advisory(advisory)
        for affected_item in relevant_affected:
            if not isinstance(affected_item, dict):
                continue
            package = affected_item.get("package")
            if not isinstance(package, dict) or not isinstance(package.get("name"), str):
                continue
            ecosystem = str(package.get("ecosystem") or "")
            if not ecosystem.startswith("Ubuntu:"):
                continue
            release = ecosystem.partition(":")[2]
            product_ids = self.repository.product_package_ids("ubuntu", package["name"])
            for cve_id in cve_ids:
                for range_item in affected_item.get("ranges", []):
                    if not isinstance(range_item, dict):
                        continue
                    events = range_item.get("events", [])
                    if not isinstance(events, list):
                        continue
                    introduced = next((event.get("introduced") for event in events
                                       if isinstance(event, dict) and "introduced" in event), None)
                    fixed = next((event.get("fixed") for event in events
                                  if isinstance(event, dict) and "fixed" in event), None)
                    last = next((event.get("last_affected") for event in events
                                 if isinstance(event, dict) and "last_affected" in event), None)
                    for product_id in product_ids:
                        self.repository.save_affected_assertion(
                            cve_id=cve_id, source_id="ubuntu", source_key=notice_id,
                            package_ecosystem="ubuntu", package_name=package["name"],
                            release_name=release, status="affected", introduced=introduced,
                            fixed=fixed, last_affected=last,
                            claim={"type": range_item.get("type"), "events": events},
                            product_id=product_id,
                        )
                versions = affected_item.get("versions", [])
                if isinstance(versions, list) and versions:
                    for product_id in product_ids:
                        self.repository.save_affected_assertion(
                            cve_id=cve_id, source_id="ubuntu", source_key=notice_id,
                            package_ecosystem="ubuntu", package_name=package["name"],
                            release_name=release, status="affected",
                            claim={"versions": versions}, product_id=product_id,
                        )
        return max(1, len(cve_ids))

    @staticmethod
    def _tracker_vulnerability(cve_id, record):
        from .models import Vulnerability
        status = str(record.get("state", record.get("status", "PUBLISHED"))).upper()
        return Vulnerability(
            cve_id, record.get("published"), record.get("last_modified", record.get("modified")),
            "REJECTED" if status in {"REJECTED", "REJECT"} else "PUBLISHED",
        )
