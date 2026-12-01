"""Superadmin-only routes for the reversible domain migration preparation."""
from __future__ import annotations

from flask import abort, current_app, jsonify, request

from .contracts import AuthorizationRequest
from .domain_ownership import DomainOwnershipError


_SAFE_ERRORS = frozenset({
    "admin_required", "domain_migration_control_unavailable",
    "domain_migration_already_frozen", "domain_migration_plugin_unavailable",
    "domain_migration_reason_required", "domain_migration_reason_invalid",
    "domain_migration_operation_mismatch", "domain_migration_plugin_still_frozen",
    "domain_migration_writers_not_frozen", "domain_migration_snapshot_unavailable",
    "domain_migration_snapshot_request_invalid", "domain_migration_registry_unavailable",
    "domain_migration_snapshot_limit_exceeded", "domain_migration_page_invalid",
    "domain_migration_crosswalk_invalid", "domain_migration_audit_unavailable",
    "administrative_reason_required", "administrative_reason_invalid",
    "domain_ownership_frozen", "domain_migration_freeze_unavailable",
    "domain_migration_ack_invalid", "domain_migration_ack_unavailable",
    "domain_migration_unfreeze_unavailable", "domain_migration_snapshot_unavailable",
    "domain_migration_page_invalid", "domain_migration_crosswalk_unavailable",
    "domain_migration_confirmation_required", "domain_migration_cutover_requires_recovery",
    "domain_migration_cutover_unavailable", "legacy_domain_source_retired",
    "domain_migration_parity_invalid", "domain_migration_parity_unavailable",
    "domain_migration_import_evidence_required",
    "domain_migration_registry_changed", "domain_migration_registry_unavailable",
    "domain_migration_plan_invalid", "domain_migration_plan_integrity_failure",
    "domain_migration_plan_requires_review", "domain_migration_plan_snapshot_mismatch",
    "domain_migration_plan_target_mismatch", "domain_migration_plan_source_mismatch",
    "domain_migration_plan_registry_mismatch", "domain_migration_plan_conflict",
    "domain_migration_plan_not_approved", "domain_migration_import_evidence_invalid",
    "domain_migration_import_evidence_unavailable",
    "domain_migration_import_rollback_required",
    "domain_migration_rollback_not_allowed",
    "domain_migration_rollback_evidence_required",
    "domain_migration_rollback_unavailable",
    "domain_migration_cutover_evidence_required",
    "domain_migration_import_readback_mismatch",
    "domain_migration_import_requires_readback",
    "domain_migration_crosswalk_source_mismatch",
    "domain_migration_registry_mismatch",
    "domain_migration_crosswalk_ambiguous",
    "domain_migration_plan_crosswalk_stale",
    "domain_ownership_provider_unavailable",
})


def _admin():
    manager = current_app.extensions.get("47flare.plugin_manager")
    if manager is None:
        abort(503)
    identity = manager.services.identity.current_identity()
    if identity is None or identity.authenticated is not True:
        abort(401)
    if identity.role != "superadmin":
        abort(403)
    try:
        allowed = manager.services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission="admin:core"))
    except Exception:
        abort(403)
    if getattr(allowed, "allowed", False) is not True:
        abort(403)
    return identity


def _service():
    result = current_app.extensions.get("47flare.domain_migration")
    if result is None:
        abort(503)
    return result


def _csrf():
    protector = current_app.extensions.get("47flare.csrf")
    return bool(protector and protector.validate_current_request() is True)


def _error(exc, status=400):
    code = exc.code if isinstance(exc, DomainOwnershipError) else "domain_migration_unavailable"
    return jsonify(error=code if code in _SAFE_ERRORS else "domain_migration_unavailable"), status


def register_domain_migration_routes(app, service):
    """Install bounded JSON endpoints; no endpoint mutates the Registry."""
    app.extensions["47flare.domain_migration"] = service

    @app.get("/dashboard/admin/core/domain-migration/status")
    def domain_migration_status():
        _admin()
        try:
            return jsonify(service.status())
        except Exception as exc:
            return _error(exc, 503)

    @app.post("/dashboard/admin/core/domain-migration/freeze")
    def domain_migration_freeze():
        _admin()
        if not _csrf():
            return jsonify(error="csrf_invalid"), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"reason"}:
            return jsonify(error="request_invalid"), 400
        try:
            return jsonify(service.freeze_core_writer(reason=data["reason"])), 201
        except Exception as exc:
            return _error(exc, 409)

    @app.post("/dashboard/admin/core/domain-migration/snapshot")
    def domain_migration_snapshot():
        _admin()
        if not _csrf():
            return jsonify(error="csrf_invalid"), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"operation_id", "reason"}:
            return jsonify(error="request_invalid"), 400
        try:
            return jsonify(service.create_snapshot(
                operation_id=data["operation_id"], reason=data["reason"])), 201
        except Exception as exc:
            return _error(exc, 409)

    @app.get("/dashboard/admin/core/domain-migration/snapshots/<snapshot_id>")
    def domain_migration_manifest(snapshot_id):
        _admin()
        try:
            return jsonify(service.snapshot_manifest(snapshot_id))
        except Exception as exc:
            return _error(exc, 404)

    @app.get("/dashboard/admin/core/domain-migration/snapshots/<snapshot_id>/<section>")
    def domain_migration_page(snapshot_id, section):
        _admin()
        try:
            cursor = request.args.get("cursor", default="0")
            limit = request.args.get("limit", default="100")
            if not cursor.isdecimal() or not limit.isdecimal():
                raise DomainOwnershipError("domain_migration_page_invalid")
            return jsonify(service.read_snapshot_page(snapshot_id=snapshot_id,
                section=section, cursor=int(cursor), limit=int(limit)))
        except Exception as exc:
            return _error(exc, 404)

    @app.post("/dashboard/admin/core/domain-migration/snapshots/<snapshot_id>/crosswalk")
    def domain_migration_crosswalk(snapshot_id):
        _admin()
        if not _csrf():
            return jsonify(error="csrf_invalid"), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"proposals"}:
            return jsonify(error="request_invalid"), 400
        try:
            return jsonify(proposals=service.stage_crosswalk(
                snapshot_id=snapshot_id, proposals=data["proposals"]))
        except Exception as exc:
            return _error(exc, 409)

    @app.get("/dashboard/admin/core/domain-migration/snapshots/<snapshot_id>/crosswalk")
    def domain_migration_staged_crosswalk(snapshot_id):
        _admin()
        try:
            return jsonify(proposals=service.staged_crosswalk(snapshot_id=snapshot_id))
        except Exception as exc:
            return _error(exc, 404)

    @app.get("/dashboard/admin/core/domain-migration/snapshots/<snapshot_id>/crosswalk/resolutions")
    def domain_migration_crosswalk_resolutions(snapshot_id):
        _admin()
        try:
            return jsonify(service.crosswalk_resolutions(snapshot_id=snapshot_id))
        except Exception as exc:
            return _error(exc, 404)

    @app.post("/dashboard/admin/core/domain-migration/snapshots/<snapshot_id>/crosswalk/<proposal_id>/resolve")
    def domain_migration_resolve_crosswalk(snapshot_id, proposal_id):
        _admin()
        if not _csrf():
            return jsonify(error="csrf_invalid"), 400
        data = request.get_json(silent=True)
        expected = {"source_domain_id", "account_id", "resource_id", "reason"}
        if not isinstance(data, dict) or set(data) != expected:
            return jsonify(error="request_invalid"), 400
        try:
            return jsonify(service.resolve_crosswalk(snapshot_id=snapshot_id,
                proposal_id=proposal_id, source_domain_id=data["source_domain_id"],
                account_id=data["account_id"], resource_id=data["resource_id"],
                reason=data["reason"]))
        except Exception as exc:
            return _error(exc, 409)

    @app.post("/dashboard/admin/core/domain-migration/unfreeze")
    def domain_migration_unfreeze():
        _admin()
        if not _csrf():
            return jsonify(error="csrf_invalid"), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"operation_id", "reason"}:
            return jsonify(error="request_invalid"), 400
        try:
            return jsonify(service.unfreeze_core_writer(
                operation_id=data["operation_id"], reason=data["reason"]))
        except Exception as exc:
            return _error(exc, 409)

    @app.post("/dashboard/admin/core/domain-migration/retire-legacy-reads")
    def domain_migration_retire_legacy_reads():
        _admin()
        if not _csrf():
            return jsonify(error="csrf_invalid"), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {
                "operation_id", "snapshot_id", "confirmation"}:
            return jsonify(error="request_invalid"), 400
        try:
            return jsonify(service.retire_legacy_reads(
                operation_id=data["operation_id"], snapshot_id=data["snapshot_id"],
                confirmation=data["confirmation"]))
        except Exception as exc:
            return _error(exc, 409)
