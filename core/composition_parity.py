"""Read-only structural snapshots and comparisons for Core compositions.

This module does not activate plugins or impose equality between legacy and
modular hosts. It reports concrete differences for an integrator to review.
"""
from __future__ import annotations

from collections import defaultdict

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
        rows.append({**difference, "classification": classification, "reason": reason})
    return rows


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

    return {
        "left_bootstrap": left.get("bootstrap"),
        "right_bootstrap": right.get("bootstrap"),
        "routes_and_methods": route_differences,
        "route_matrix": matrix,
        "route_matrix_summary": matrix_summary,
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
