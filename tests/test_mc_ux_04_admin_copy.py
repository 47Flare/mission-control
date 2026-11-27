from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader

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


def test_admin_and_service_forms_fit_narrow_viewports():
    administration = (ROOT / "templates/core_administration.html").read_text(encoding="utf-8-sig")
    services = (ROOT / "templates/core_services.html").read_text(encoding="utf-8-sig")
    assert "minmax(min(320px,100%),1fr)" in administration
    assert "min-width:0" in administration
    assert "max-width:100%" in administration
    assert "minmax(min(320px,100%),1fr)" in services
    assert "minmax(min(190px,100%),1fr)" in services
    assert "max-width:100%" in services


def test_dashboard_admin_shortcuts_remain_superadmin_scoped_and_route_checked():
    source = (ROOT / "templates/dashboard_modular.html").read_text(encoding="utf-8-sig")
    assert "{% if core_identity_role == 'superadmin' %}<section class=\"admin-start\"" in source
    for path in (
        "/dashboard/admin/core/customers",
        "/dashboard/admin/core/accounts",
        "/dashboard/admin/core/packages",
        "/dashboard/admin/core/services",
    ):
        assert f"core_path_available('{path}')" in source
        assert f'href="{path}"' in source


def test_dashboard_keeps_existing_shell_navigation_and_tool_hub():
    source = (ROOT / "templates/dashboard_modular.html").read_text(encoding="utf-8-sig")
    assert "{% include '_tool_hub.html' %}" in source
    assert "{% include '_nav.html' %}" in source


@pytest.mark.parametrize("role, expected", [("superadmin", True), ("client", False)])
def test_dashboard_admin_shortcuts_render_for_superadmin_only(role, expected):
    environment = Environment(loader=FileSystemLoader(ROOT / "templates"))
    template = environment.get_template("dashboard_modular.html")
    rendered = template.render(
        dashboard_language="pt-PT",
        dashboard_role_label="Administração" if role == "superadmin" else "Cliente",
        dashboard_identity_label="",
        core_identity_role=role,
        client_context=None,
        client_context_count=0,
        core_path_available=lambda _path: True,
        dashboard_pins_enabled=False,
        dashboard_tools=[],
        dashboard_shell_tools=[],
        dashboard_logout_enabled=False,
        session={},
    )
    assert ("Começar uma tarefa de administração" in rendered) is expected
    assert "class=\"dock\"" in rendered
    assert "id=\"command-input\"" in rendered
