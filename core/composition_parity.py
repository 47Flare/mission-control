"""Read-only structural snapshots and comparisons for Core compositions.

This module does not activate plugins or impose equality between legacy and
modular hosts. It reports concrete differences for an integrator to review.
"""
from __future__ import annotations

from collections import defaultdict
from html.parser import HTMLParser
import re

from .csrf import MUTATING_METHODS, SAFE_METHODS


# Deliberately narrow allowlist: snapshots are often stored as audit artifacts.
# Never serialize arbitrary Flask config (which can contain signing keys,
# database paths, credentials, or customer-specific values).
SAFE_HOST_CONFIG_KEYS = (
    "FLAREBO_LAB",
    "CORE_LAB_AUTH_ENABLED",
    "MAIL_LAB_UI",
    "MAIL_CONNECTION_TEST_ENABLED",
    "SESSION_COOKIE_SECURE",
    "SESSION_COOKIE_HTTPONLY",
    "SESSION_COOKIE_SAMESITE",
    "SESSION_REFRESH_EACH_REQUEST",
)


# G47's reviewed mapping of the G46 bootstrap delta. This labels observed
# route records; it does not claim behavioral parity. Unknown paths remain
# explicitly unverified instead of being silently treated as intentional.
_G47_ROUTE_CLASSES = {
    "/dashboard/": (
        "intentional_endpoint_alias",
        "Same landing URL; endpoint name differs between compositions.",
    ),
    "/dashboard/preferences.js": (
        "intentional_endpoint_alias",
        "Same static asset URL; endpoint name differs between compositions.",
    ),
    "/dashboard/core-customers.js": (
        "modular_shell_asset",
        "Customer form behavior is served as a same-origin modular shell asset to satisfy the host script policy.",
    ),
    "/dashboard/core-packages.js": (
        "modular_shell_asset",
        "Package defaults editor is served as a same-origin modular shell asset to satisfy the host script policy.",
    ),
    "/dashboard/core-admin-ui.js": (
        "modular_shell_asset",
        "Core administration interactions are served as a same-origin modular shell asset to satisfy the host script policy.",
    ),
    "/dashboard/brand.svg": (
        "modular_shell_asset",
        "Brand asset is served by the modular shell; legacy has no same-path asset route.",
    ),
    "/dashboard/superadmin-autofill-guard.js": (
        "modular_shell_asset",
        "Autofill-guard asset is served by the modular shell; legacy has no same-path asset route.",
    ),
    "/dashboard/quick-actions": (
        "authorization_divergence",
        "Same action path, but invalid CSRF is rejected as 403 by legacy and 400 by modular; valid admin actions and client denial are tested.",
    ),
    "/dashboard/logout": (
        "lab_auth_substitution",
        "The modular runner substitutes its synthetic lifecycle for legacy logout.",
    ),
    "/dashboard/login": (
        "auth_migration_gap",
        "Legacy admin login route has no same-path modular route; real OAuth is not migrated.",
    ),
    "/dashboard/login/google": (
        "auth_migration_gap",
        "Legacy Google login route has no same-path modular route; provider flow is unverified.",
    ),
    "/dashboard/client/login": (
        "auth_migration_gap",
        "Legacy client login route has no same-path modular route.",
    ),
    "/dashboard/client/login/google": (
        "auth_migration_gap",
        "Legacy client Google login route has no same-path modular route.",
    ),
    "/dashboard/domains": (
        "missing_feature",
        "Legacy monitoring overview is not mounted by the modular composition.",
    ),
    "/dashboard/domains/alerts": (
        "missing_feature",
        "Legacy alert-management action is not mounted by the modular composition.",
    ),
    "/dashboard/domains/recipients": (
        "missing_feature",
        "Legacy notification-recipient action is not mounted by the modular composition.",
    ),
    "/dashboard/incidents/<incident_id>": (
        "missing_feature",
        "Legacy incident detail is not mounted by the modular composition.",
    ),
}

_G48_ROUTE_GROUPS = {
    "/dashboard/": "endpoint_alias",
    "/dashboard/preferences.js": "endpoint_alias",
    "/dashboard/core-customers.js": "modular_shell_asset",
    "/dashboard/core-packages.js": "modular_shell_asset",
    "/dashboard/core-admin-ui.js": "modular_shell_asset",
    "/dashboard/quick-actions": "quick_actions_csrf",
    "/dashboard/logout": "lab_logout_substitution",
    "/dashboard/login": "legacy_auth_routes",
    "/dashboard/login/google": "legacy_auth_routes",
    "/dashboard/client/login": "legacy_auth_routes",
    "/dashboard/client/login/google": "legacy_auth_routes",
    "/dashboard/domains": "domains_read",
    "/dashboard/domains/alerts": "domains_alerts",
    "/dashboard/domains/recipients": "domains_recipients",
    "/dashboard/incidents/<incident_id>": "incident_read",
}

# Scenario-specific response evidence. A generic page marker cannot establish
# that the requested functional record was rendered correctly.
FUNCTIONAL_EVIDENCE_FIELDS = {
    "domains_read": frozenset({"domain", "status", "checked_at"}),
    "incident_read": frozenset({"incident_id", "status", "confirmed_at"}),
}


def _valid_evidence_timestamp(value):
    if not isinstance(value, str) or not value:
        return False
    from datetime import datetime
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


class _FunctionalEvidenceHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text = []
        self.data_domains = []
        self.data_incident_ids = []
        self.timestamps = []
        self._tag_stack = []

    def handle_starttag(self, _tag, attrs):
        tag = _tag.casefold()
        attr_map = {name.casefold(): value for name, value in attrs}
        hidden = ("hidden" in attr_map or attr_map.get("aria-hidden", "").casefold() == "true")
        ignored = (bool(self._tag_stack and self._tag_stack[-1][1]) or hidden
                   or tag in {"script", "style", "template"})
        if tag not in {"area", "base", "br", "col", "embed", "hr", "img",
                       "input", "link", "meta", "param", "source", "track", "wbr"}:
            self._tag_stack.append((tag, ignored))
        if attr_map.get("data-domain"):
            self.data_domains.append(attr_map["data-domain"])
        if attr_map.get("data-incident-id"):
            self.data_incident_ids.append(attr_map["data-incident-id"])
        for name, value in attrs:
            if name.casefold() == "datetime" and value:
                self.timestamps.append(value)

    def handle_endtag(self, tag):
        tag = tag.casefold()
        for index in range(len(self._tag_stack) - 1, -1, -1):
            if self._tag_stack[index][0] == tag:
                del self._tag_stack[index:]
                break

    def handle_data(self, data):
        if not self._tag_stack or not self._tag_stack[-1][1]:
            self.text.append(data)


def functional_evidence_from_content(group: str, path: str, body: str) -> dict:
    """Extract scenario-specific markers that are present in rendered HTML.

    Values are copied only from the candidate response. In particular, an ID
    in the request path is not treated as proof that the response represented
    that ID; the rendered response must carry the marker itself.
    """
    parser = _FunctionalEvidenceHTML()
    parser.feed(body or "")
    text = " ".join(parser.text)
    if group == "domains_read":
        evidence = {}
        domain_pattern = r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        match = re.search(domain_pattern, text)
        if match:
            evidence["domain"] = match.group(0)
        else:
            data_domain = next((value.strip() for value in parser.data_domains
                                if re.fullmatch(domain_pattern, value.strip())), None)
            if data_domain:
                evidence["domain"] = data_domain
        lowered = text.casefold()
        if "disponível" in lowered or "available" in lowered:
            evidence["status"] = "ok"
        elif "indisponível" in lowered or "unavailable" in lowered:
            evidence["status"] = "down"
        elif "pendente" in lowered or "pending" in lowered:
            evidence["status"] = "pending"
        elif "a verificar" in lowered or "needs review" in lowered:
            evidence["status"] = "review"
        if parser.timestamps:
            evidence["checked_at"] = parser.timestamps[0]
        return evidence
    if group == "incident_read":
        evidence = {}
        incident_id = path.rstrip("/").rsplit("/", 1)[-1]
        if (incident_id and
                (incident_id in text or incident_id in parser.data_incident_ids)):
            evidence["incident_id"] = incident_id
        for status in ("OFFLINE", "RECOVERED", "DOWN", "UP", "OK"):
            if re.search(rf"(?<![A-Z]){status}(?![A-Z])", text, re.IGNORECASE):
                evidence["status"] = status.upper()
                break
        timestamp = next((value for value in parser.timestamps
                          if _valid_evidence_timestamp(value)), None)
        if timestamp is None:
            timestamp_match = re.search(
                r"20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
                r"(?:Z|[+-]\d{2}:?\d{2})?", text)
            timestamp = timestamp_match.group(0) if timestamp_match else None
        if timestamp:
            evidence["confirmed_at"] = timestamp
        return evidence
    return {}


def _g47_route_classification(path):
    known = _G47_ROUTE_CLASSES.get(path)
    if known:
        return known
    if (path.startswith("/__lab/") or path in {
            "/auth/session/renew", "/client/login", "/core/health",
            "/login", "/preferences.js", "/__fixture/<role>",
            "/favicon.svg"}):
        return (
            "harness_dependency",
            "Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route.",
        )
    return (
        "not_verified",
        "No G47 contract classification or behavioral evidence is recorded for this route.",
    )


def _route_matrix(route_differences):
    rows = []
    for difference in route_differences:
        classification, reason = _g47_route_classification(difference["path"])
        group = _G48_ROUTE_GROUPS.get(difference["path"])
        if group is None and classification == "harness_dependency":
            group = "modular_test_harness"
        rows.append({**difference, "classification": classification,
                     "group": group or "unmapped", "reason": reason})
    return rows


def compare_http_evidence(baseline: dict, candidate: dict) -> dict:
    """Compare sanitized black-box cases under identical fixture identities.

    Each case is keyed by bootstrap, profile, permissions, context, services,
    method, path and probe. A missing or changed key is unverified; fixtures
    are never silently treated as equivalent when their security context differs.
    """
    key_fields = ("bootstrap", "profile", "permissions", "context",
                  "services", "method", "path", "probe")
    compared_fields = ("status", "endpoint", "content", "functional_evidence",
                       "authorization", "csrf", "isolation", "navigation",
                       "effects")

    def index(document):
        output = {}
        for case in document.get("cases", []):
            key = tuple(case.get(field) for field in key_fields)
            try:
                hash(key)
            except TypeError:
                # Context/permission declarations may be structured values;
                # compare them canonically without serializing HTTP bodies.
                import json
                key = tuple(json.dumps(case.get(field), sort_keys=True,
                                       separators=(",", ":"))
                            if isinstance(case.get(field), (dict, list)) else
                            case.get(field) for field in key_fields)
            if key in output:
                raise ValueError(
                    "duplicate HTTP evidence case key; refusing to discard "
                    f"an observation: {key!r}")
            output[key] = case
        return output

    def evidence_status(case):
        required = FUNCTIONAL_EVIDENCE_FIELDS.get(case.get("group"))
        if required is None:
            return "not_required"
        evidence = case.get("functional_evidence")
        if not isinstance(evidence, dict):
            return "missing"
        missing = [field for field in required
                   if evidence.get(field) is None or evidence.get(field) == ""]
        if case.get("group") == "incident_read":
            requested_id = case.get("path", "").rstrip("/").rsplit("/", 1)[-1]
            if (evidence.get("incident_id") is not None
                    and evidence.get("incident_id") != requested_id):
                missing.append("incident_id_match")
            if (evidence.get("status") is not None
                    and evidence.get("status") not in {
                        "OFFLINE", "RECOVERED", "DOWN", "UP", "OK"}):
                missing.append("status_value")
            if (evidence.get("confirmed_at") is not None
                    and not _valid_evidence_timestamp(evidence.get("confirmed_at"))):
                missing.append("confirmed_at_format")
        elif case.get("group") == "domains_read":
            if (evidence.get("domain") is not None
                    and not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                                         str(evidence.get("domain", "")))):
                missing.append("domain_format")
            if (evidence.get("status") is not None
                    and evidence.get("status") not in {"ok", "down", "pending", "review"}):
                missing.append("status_value")
            if (evidence.get("checked_at") is not None
                    and not _valid_evidence_timestamp(evidence.get("checked_at"))):
                missing.append("checked_at_format")
        return "complete" if not missing else "missing:" + ",".join(sorted(set(missing)))

    def dimension(before_value, after_value):
        if before_value is None and after_value is None:
            return "not_observed"
        return "unchanged" if before_value == after_value else "changed"

    before, after = index(baseline), index(candidate)
    case_keys = sorted(set(before) | set(after), key=repr)
    rows = []
    for key in case_keys:
        left, right = before.get(key), after.get(key)
        context = {field: (left or right).get(field) for field in key_fields}
        if left is None or right is None:
            rows.append({**context, "result": "not_verified",
                         "structural_result": "not_verified",
                         "http_content_result": "not_verified",
                         "authorization_result": "not_verified",
                         "csrf_result": "not_verified",
                         "effects_result": "not_observed",
                         "reason": "The same profile, permissions, context, services, method and path were not observed in both captures."})
            continue
        changes = {field: {"before": left.get(field), "after": right.get(field)}
                   for field in compared_fields
                   if left.get(field) != right.get(field)}
        group = right.get("group") or left.get("group")
        context["group"] = group
        if left.get("endpoint") and right.get("endpoint"):
            structural_result = ("unchanged" if left.get("endpoint") == right.get("endpoint")
                                 else "endpoint_changed")
        elif right.get("endpoint"):
            structural_result = "route_added"
        elif left.get("endpoint"):
            structural_result = "route_removed"
        else:
            structural_result = "route_absent"
        required_evidence = evidence_status(right)
        http_changed = any(left.get(field) != right.get(field)
                           for field in ("status", "content", "functional_evidence"))
        if (right.get("status") == 200 and right.get("authorization") == "allow"
                and required_evidence == "complete"):
            http_content_result = "functional_evidence_complete"
        elif (right.get("status") == 200 and group in FUNCTIONAL_EVIDENCE_FIELDS
              and required_evidence != "complete"):
            http_content_result = "functional_evidence_incomplete"
        else:
            http_content_result = "changed" if http_changed else "unchanged"
        authorization_result = dimension(left.get("authorization"),
                                         right.get("authorization"))
        csrf_result = dimension(left.get("csrf"), right.get("csrf"))
        effects_result = dimension(left.get("effects"), right.get("effects"))
        if not changes:
            result = "unchanged"
        elif group in {"modular_test_harness", "endpoint_alias",
                       "lab_logout_substitution"}:
            result = "intentional_difference"
        elif (right.get("status") == 200
              and required_evidence == "complete"
              and left.get("status") in (404, 503)
              and right.get("authorization") == "allow"):
            result = "resolved"
        elif (left.get("endpoint") is None
              and right.get("authorization") == "deny"
              and right.get("status") in (401, 403)):
            result = "policy_enforced"
        elif (left.get("endpoint") is None and right.get("endpoint")
              and right.get("status") == 200
              and not right.get("content")
              and right.get("method") in {"HEAD", "OPTIONS"}):
            result = "method_mounted_unverified"
        elif ((left.get("authorization") in {"allow", "deny"}
               and left.get("authorization") != right.get("authorization"))
              or (left.get("csrf") in {"accepted", "rejected"}
                  and left.get("csrf") != right.get("csrf"))
              or (left.get("isolation") is not None
                  and left.get("isolation") != right.get("isolation"))):
            result = "policy_divergence"
        elif (left.get("status") != right.get("status")
              and left.get("authorization") == right.get("authorization") == "deny"
              and left.get("csrf") == right.get("csrf") == "rejected"):
            result = "policy_response_difference"
        elif (group in {"domains_read", "incident_read", "domains_alerts",
                        "domains_recipients", "legacy_auth_routes"}
              and right.get("status") in (404, 503)):
            result = "real_gap"
        elif changes.get("navigation"):
            result = "navigation_change"
        else:
            result = "behavior_change_review"
        rows.append({**context, "result": result, "changes": changes,
                     "structural_result": structural_result,
                     "http_content_result": http_content_result,
                     "authorization_result": authorization_result,
                     "csrf_result": csrf_result,
                     "effects_result": effects_result,
                     "http_status": right.get("status"),
                     "content_markers": right.get("content", []),
                     "functional_evidence": right.get("functional_evidence"),
                     "authorization": right.get("authorization"),
                     "csrf": right.get("csrf"),
                     "effects": right.get("effects"),
                     "functional_evidence_status": required_evidence})

    summary = {}
    for row in rows:
        summary[row["result"]] = summary.get(row["result"], 0) + 1
    return {"cases": rows, "summary": summary}


def compare_auth_evidence(legacy: dict, modular: dict) -> dict:
    """Compare sanitized Core-auth journeys across two bootstraps.

    Each row keeps route presence, response/content, method, CSRF,
    authorization, session transitions and synthetic side effects independent.
    Missing journeys remain explicit; no aggregate parity claim is inferred.
    """
    key_fields = ("journey", "method", "path", "profile", "context")

    def index(document, bootstrap):
        rows = {}
        for case in document.get("cases", []):
            key = tuple(case.get(field) for field in key_fields)
            if key in rows:
                raise ValueError(f"duplicate auth evidence case: {key!r}")
            rows[key] = {**case, "bootstrap": bootstrap}
        return rows

    before, after = index(legacy, "legacy"), index(modular, "modular")
    output = []
    dimensions = ("status", "content", "csrf", "authorization",
                  "session_transition", "effects")
    for key in sorted(set(before) | set(after), key=repr):
        left, right = before.get(key), after.get(key)
        row = {field: value for field, value in zip(key_fields, key)}
        if left is None or right is None:
            observed = right or left
            row.update({field: observed.get(field) for field in dimensions})
            row.update(route_presence="present_modular" if right else "missing_modular",
                       http_content="not_compared", csrf_result="not_compared",
                       authorization_result="not_compared",
                       session_result="not_compared", effects_result="not_compared",
                       result="not_verified")
        else:
            row.update(route_presence=("present_both" if left.get("route_present")
                                       and right.get("route_present") else
                                       "missing_in_one"),
                       status={"legacy": left.get("status"), "modular": right.get("status")},
                       content={"legacy": left.get("content"), "modular": right.get("content")},
                       csrf_result={"legacy": left.get("csrf"), "modular": right.get("csrf")},
                       authorization_result={"legacy": left.get("authorization"), "modular": right.get("authorization")},
                       session_result={"legacy": left.get("session_transition"), "modular": right.get("session_transition")},
                       effects_result={"legacy": left.get("effects"), "modular": right.get("effects")})
            row["http_content"] = "same" if (left.get("status"), left.get("content")) == (right.get("status"), right.get("content")) else "different"
            row["result"] = "unchanged" if all(left.get(name) == right.get(name) for name in dimensions) else "behavior_difference"
        output.append(row)
    summary = {}
    for row in output:
        summary[row["result"]] = summary.get(row["result"], 0) + 1
    return {"cases": output, "summary": summary}


def compare_route_baseline(baseline_legacy: dict, baseline_modular: dict,
                           after_legacy: dict, after_modular: dict,
                           http_parity: dict | None = None) -> dict:
    """Compare the frozen G47 delta groups with a later composition pair.

    This intentionally reports route presence separately from HTTP content and
    authorization evidence. A mounted path alone never marks a feature done.
    """
    before = compare_compositions(baseline_legacy, baseline_modular)
    after = compare_compositions(after_legacy, after_modular)

    def endpoint_map(snapshot):
        result = defaultdict(set)
        for route in snapshot.get("routes", []):
            for method in route.get("methods", []):
                result[(route["path"], method)].add(route["endpoint"])
        return result

    legacy_now = endpoint_map(after_legacy)
    modular_now = endpoint_map(after_modular)
    after_delta_keys = {(item["path"], item["method"])
                        for item in after["routes_and_methods"]}
    rows = []
    baseline_keys = set()
    excluded = {"harness_dependency", "intentional_endpoint_alias",
                "lab_auth_substitution"}
    functional = {"missing_feature", "auth_migration_gap"}

    def path_matches(template, observed):
        import re
        pattern = re.sub(r"<[^/]+>", r"[^/]+", template)
        return re.fullmatch(pattern, observed) is not None

    for original in before["route_matrix"]:
        key = (original["path"], original["method"])
        baseline_keys.add(key)
        group = original["group"]
        if original["classification"] in excluded:
            result = "intentional"
        elif original["classification"] == "authorization_divergence":
            result = "policy_review"
        elif original["classification"] in functional:
            if key in modular_now:
                result = "content_unverified"
            else:
                result = "real_gap"
        else:
            result = "not_verified"
        row = {
            "path": key[0], "method": key[1],
            "group": group, "baseline_classification": original["classification"],
            "result": result,
            "baseline_legacy_endpoints": original["left_endpoints"],
            "baseline_modular_endpoints": original["right_endpoints"],
            "after_legacy_endpoints": sorted(legacy_now.get(key, ())),
            "after_modular_endpoints": sorted(modular_now.get(key, ())),
            "remaining_composition_difference": key in after_delta_keys,
            "structural_result": "present" if key in modular_now else "missing",
            "http_content_result": "not_observed",
            "authorization_result": "not_observed",
            "csrf_result": "not_observed",
            "effects_result": "not_observed",
        }
        if http_parity and original["classification"] in functional:
            admin_cases = [case for case in http_parity.get("cases", [])
                           if case.get("bootstrap") == "modular"
                           and case.get("profile") == "admin"
                           and case.get("method") == key[1]
                           and path_matches(key[0], case.get("path", ""))
                           and case.get("probe") == "read"]
            if admin_cases:
                observed = admin_cases[0]
                changes = observed.get("changes", {})
                row["admin_http_status"] = changes.get("status", {}).get("after")
                row["admin_http_result"] = observed.get("result")
                row["admin_content_markers"] = changes.get("content", {}).get("after", [])
                for field in ("http_content_result", "authorization_result",
                              "csrf_result", "effects_result"):
                    row[field] = observed.get(field, "not_observed")
                row["admin_authorization"] = observed.get("authorization")
                row["admin_csrf"] = observed.get("csrf")
                row["admin_effects"] = observed.get("effects")
                row["admin_functional_evidence"] = observed.get("functional_evidence")
                if (observed.get("result") == "resolved"
                        and observed.get("http_content_result")
                        == "functional_evidence_complete"):
                    row["result"] = "resolved"
                elif observed.get("result") == "method_mounted_unverified":
                    row["result"] = "method_mounted_unverified"
        rows.append(row)

    new_keys = after_delta_keys - baseline_keys
    for path, method in sorted(new_keys):
        rows.append({
            "path": path, "method": method, "group": "unmapped",
            "baseline_classification": "new_difference",
            "result": "not_verified",
            "baseline_legacy_endpoints": [], "baseline_modular_endpoints": [],
            "after_legacy_endpoints": sorted(legacy_now.get((path, method), ())),
            "after_modular_endpoints": sorted(modular_now.get((path, method), ())),
            "remaining_composition_difference": True,
        })

    summary = {}
    for row in rows:
        summary[row["result"]] = summary.get(row["result"], 0) + 1
    return {"baseline_head_facts": {
                "route_differences": len(before["routes_and_methods"]),
                "policies": len(before["policies"])},
            "after_head_facts": {
                "route_differences": len(after["routes_and_methods"]),
                "policies": len(after["policies"])},
            "rows": rows, "summary": summary}


def _safe_host_configuration(app):
    result = {}
    for key in SAFE_HOST_CONFIG_KEYS:
        if key not in app.config:
            continue
        value = app.config[key]
        if value is None or isinstance(value, (bool, int, str)):
            result[key] = value
        else:
            # Preserve the fact that an unexpected value is configured without
            # serializing its contents.
            result[key] = {"configured": True, "value_type": type(value).__name__}
    return result


def snapshot_composition(app, *, navigation=None) -> dict:
    """Return route, plugin, policy, dependency and optional navigation facts."""
    routes = []
    endpoint_routes = defaultdict(list)
    for rule in app.url_map.iter_rules():
        methods = sorted(rule.methods or ())
        routes.append({"path": rule.rule, "endpoint": rule.endpoint,
                       "methods": methods})
        for method in methods:
            endpoint_routes[rule.endpoint].append((rule.rule, method))
    routes.sort(key=lambda item: (item["path"], item["endpoint"], item["methods"]))

    manager = app.extensions.get("47flare.plugin_manager")
    modules = []
    policies = []
    csrf_gaps = []
    csrf_guard_registered = False
    if manager is not None:
        for name in sorted(set(manager.sources) | set(manager.states)):
            source = manager.sources.get(name)
            diagnostic = manager.diagnostics.get(name, {})
            modules.append({
                "name": name,
                "source_discovered": source is not None,
                "state": manager.states.get(name, "missing"),
                "diagnostic": diagnostic.get("code"),
                "version": source.manifest.version if source else None,
                "entrypoint": source.manifest.entrypoint if source else None,
                "dependencies": sorted(source.manifest.dependencies) if source else [],
                "initialize_on_startup": source.initialize_on_startup if source else None,
                "active": name in manager._instances,
            })
        for (endpoint, method), permission in sorted(manager._route_policies.items()):
            for path, _registered_method in endpoint_routes.get(endpoint, ()):
                if _registered_method == method:
                    policies.append({"path": path, "endpoint": endpoint,
                                     "method": method, "permission": permission})
        csrf_guard_registered = any(
            getattr(callback, "__self__", None) is manager
            and getattr(callback, "__func__", None) is type(manager)._guard_plugin_request
            for callbacks in app.before_request_funcs.values()
            for callback in callbacks
        )
        for rule in app.url_map.iter_rules():
            if rule.endpoint not in manager._plugin_endpoints:
                continue
            for method in sorted(rule.methods or ()):
                requires_policy = method not in SAFE_METHODS or method in MUTATING_METHODS
                if requires_policy and (rule.endpoint, method) not in manager._route_policies:
                    csrf_gaps.append({"path": rule.rule, "endpoint": rule.endpoint,
                                      "method": method, "reason": "missing_method_policy"})
                if requires_policy and not csrf_guard_registered:
                    csrf_gaps.append({"path": rule.rule, "endpoint": rule.endpoint,
                                      "method": method, "reason": "core_guard_not_registered"})

    blueprints = sorted(app.blueprints)
    return {
        "schema_version": 2,
        "bootstrap": app.extensions.get("47flare.dashboard.bootstrap", "unlabelled"),
        "safe_host_configuration": _safe_host_configuration(app),
        "routes": routes,
        "blueprints": blueprints,
        "modules": modules,
        "route_policies": sorted(policies, key=lambda item: (
            item["path"], item["method"], item["endpoint"], item["permission"])),
        "plugin_csrf": {"guard_registered": csrf_guard_registered,
                        "uncovered_mutations": csrf_gaps},
        "navigation": navigation or {},
    }


def compare_compositions(left: dict, right: dict) -> dict:
    """Report differences; never treats differing route counts as a failure."""
    def route_map(snapshot):
        grouped = defaultdict(set)
        for route in snapshot.get("routes", []):
            for method in route.get("methods", []):
                grouped[(route["path"], method)].add(route["endpoint"])
        return {key: sorted(endpoints) for key, endpoints in grouped.items()}

    left_routes = route_map(left)
    right_routes = route_map(right)
    route_keys = set(left_routes) | set(right_routes)
    route_differences = [
        {"path": path, "method": method,
         "left_endpoints": left_routes.get((path, method), []),
         "right_endpoints": right_routes.get((path, method), [])}
        for path, method in sorted(route_keys)
        if left_routes.get((path, method), []) != right_routes.get((path, method), [])
    ]

    def policy_map(snapshot):
        grouped = defaultdict(set)
        for item in snapshot.get("route_policies", []):
            grouped[(item["path"], item["method"])].add(
                (item["endpoint"], item["permission"]))
        return {key: sorted(policies) for key, policies in grouped.items()}

    left_policies, right_policies = policy_map(left), policy_map(right)
    policy_keys = set(left_policies) | set(right_policies)
    policy_differences = [
        {"path": path, "method": method,
         "left_policies": left_policies.get((path, method), []),
         "right_policies": right_policies.get((path, method), [])}
        for path, method in sorted(policy_keys)
        if left_policies.get((path, method), []) != right_policies.get((path, method), [])
    ]

    def module_map(snapshot):
        return {item["name"]: item for item in snapshot.get("modules", [])}

    left_modules, right_modules = module_map(left), module_map(right)
    module_names = set(left_modules) | set(right_modules)
    module_differences = [
        {"name": name, "left": left_modules.get(name), "right": right_modules.get(name)}
        for name in sorted(module_names)
        if left_modules.get(name) != right_modules.get(name)
    ]
    navigation_differences = {}
    for role in sorted(set(left.get("navigation", {})) | set(right.get("navigation", {}))):
        left_paths = set(left.get("navigation", {}).get(role, []))
        right_paths = set(right.get("navigation", {}).get(role, []))
        if left_paths != right_paths:
            navigation_differences[role] = {
                "left_only": sorted(left_paths - right_paths),
                "right_only": sorted(right_paths - left_paths),
            }

    left_config = left.get("safe_host_configuration", {})
    right_config = right.get("safe_host_configuration", {})
    configuration_differences = [
        {"key": key, "left": left_config.get(key), "right": right_config.get(key)}
        for key in sorted(set(left_config) | set(right_config))
        if left_config.get(key) != right_config.get(key)
    ]

    matrix = _route_matrix(route_differences)
    matrix_summary = {}
    for item in matrix:
        matrix_summary[item["classification"]] = (
            matrix_summary.get(item["classification"], 0) + 1)
    group_summary = {}
    for item in matrix:
        group_summary[item["group"]] = group_summary.get(item["group"], 0) + 1

    return {
        "left_bootstrap": left.get("bootstrap"),
        "right_bootstrap": right.get("bootstrap"),
        "routes_and_methods": route_differences,
        "route_matrix": matrix,
        "route_matrix_summary": matrix_summary,
        "route_group_summary": group_summary,
        "policies": policy_differences,
        "modules_and_dependencies": module_differences,
        "safe_host_configuration": configuration_differences,
        "navigation": navigation_differences,
        "csrf_gaps": {
            "left": left.get("plugin_csrf", {}).get("uncovered_mutations", []),
            "right": right.get("plugin_csrf", {}).get("uncovered_mutations", []),
        },
        "equal": not any((route_differences, policy_differences,
                           module_differences, navigation_differences,
                           configuration_differences,
                           left.get("plugin_csrf", {}).get("uncovered_mutations"),
                           right.get("plugin_csrf", {}).get("uncovered_mutations"))),
    }
