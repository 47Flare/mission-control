from pathlib import Path

import pytest
from jinja2 import Environment

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = (
    "templates/dashboard_modular.html",
    "templates/core_administration.html",
    "templates/core_customers.html",
    "templates/core_packages.html",
    "templates/core_services.html",
    "templates/core_account_infrastructure.html",
    "templates/resources.html",
)


@pytest.mark.parametrize("relative_path", TEMPLATES)
def test_mc_ux_04_core_templates_parse(relative_path):
    source = (ROOT / relative_path).read_text(encoding="utf-8-sig")
    Environment().parse(source)


def test_customer_flow_keeps_existing_core_post_contract():
    source = (ROOT / "templates/core_customers.html").read_text(encoding="utf-8-sig")
    assert 'action="/dashboard/admin/core/customers"' in source
    for name in ("account_name", "display_name", "email", "package_id", "service_ids"):
        assert f'name="{name}"' in source


def test_package_flow_keeps_existing_core_post_contract():
    source = (ROOT / "templates/core_packages.html").read_text(encoding="utf-8-sig")
    assert 'action="/dashboard/admin/core/packages"' in source
    assert 'name="service_limits"' in source
    assert 'name="action" value="assign"' in source
    assert 'name="action" value="assignment_status"' in source


def test_service_and_disk_limit_forms_keep_their_current_routes():
    services = (ROOT / "templates/core_services.html").read_text(encoding="utf-8-sig")
    resources = (ROOT / "templates/resources.html").read_text(encoding="utf-8-sig")
    assert 'name="action" value="create_catalog"' in services
    assert 'name="action" value="associate"' in services
    assert 'action="/dashboard/resources/{{ row.item.id }}"' in resources
    assert 'name="disk_quota_gib"' in resources
    assert 'name="inode_quota"' in resources


def test_account_resource_view_remains_read_only():
    source = (ROOT / "templates/core_account_infrastructure.html").read_text(encoding="utf-8-sig")
    assert "resources" in source
    assert "relations" in source
    assert "<form" not in source
