from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = (
    "templates/dashboard_modular.html",
    "templates/_nav.html",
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


def test_global_settings_menu_is_role_contextual_and_preserves_search():
    environment = Environment(loader=FileSystemLoader(ROOT / "templates"))
    template = environment.get_template("_nav.html")
    synthetic_tool = {"name": ("Tickets", "Tickets"),
                      "description": ("Pedidos", "Requests"),
                      "category": ("Suporte", "Support"),
                      "path": "/dashboard/tickets"}
    admin = template.render(core_identity_role="superadmin",
                            session={"admin_sub": "synthetic-admin"},
                            core_path_available=lambda _path: True,
                            dashboard_shell_tools=[synthetic_tool], dashboard_logout_enabled=False)
    client = template.render(core_identity_role="client",
                             session={"user_id": "synthetic-client"},
                             core_path_available=lambda _path: True,
                             dashboard_shell_tools=[synthetic_tool], dashboard_logout_enabled=False)

    assert 'placeholder="Menu e Pesquisa"' in admin
    assert "data-search" in admin
    assert 'data-lang-choice="auto"' in admin and 'data-lang-choice="pt-PT"' in admin
    assert 'data-lang-choice="en"' in admin
    assert 'data-theme-choice="system"' in admin
    assert 'data-theme-choice="dark"' in admin and 'data-theme-choice="light"' in admin
    assert 'href="/dashboard/admin/core/permissions"' in admin
    assert 'href="/dashboard/admin/core/permissions"' not in client
    assert 'href="/dashboard/notifications"' in client
    assert 'data-open-account' in admin and 'class="mark"' in admin
    assert client.count('class="settings-links"') == 1
    assert 'class="settings-footer"' in admin and 'class="settings-footer"' in client
    assert 'aria-label="Modo escuro"' in admin and 'aria-label="Modo claro"' in admin
    assert 'title="Dark mode"' not in admin  # starts in PT; JS localizes both label and tooltip
    assert 'SETTINGS</' not in admin and 'THEME</' not in admin and 'LANGUAGE</' not in admin
    assert admin.count('class="settings-links"') == 1
    for path in (
        "/dashboard/admin/core",
        "/dashboard/admin/core/accounts",
        "/dashboard/admin/core/users",
        "/dashboard/admin/core/superadmins",
        "/dashboard/admin/core/packages",
        "/dashboard/admin/core/services",
        "/dashboard/admin/core/permissions",
        "/dashboard/admin/logs-audit",
    ):
        assert f'href="{path}"' in admin


def test_account_membership_controls_keep_routes_csrf_and_responsive_sizing():
    source = (ROOT / "templates/core_account_infrastructure.html").read_text(encoding="utf-8-sig")
    assert 'class="form-grid member-control-form"' in source
    assert 'name="action" value="membership_role_update"' in source
    assert 'name="action" value="permission_grant"' in source
    assert 'name="csrf" value="{{ csrf }}"' in source
    assert 'data-confirm-pt="Isto termina todas as sessões deste utilizador. Continuar?"' in source
    assert 'class="security-action-form destructive-action"' in source
    assert 'aria-label="Ações de segurança"' in source
    assert "grid-template-columns:minmax(0,1fr) auto" in source
    assert "@media(max-width:600px)" in source


def test_preferences_script_uses_core_api_and_supports_new_search_label():
    source = (ROOT / "static/preferences.js").read_text(encoding="utf-8")
    assert "'Menu e Pesquisa':'Menu and Search'" in source
    assert "'Ações de segurança':'Security actions'" in source
    assert "window.AtlasPreferences" in source
    assert "fetch('/api/v1/core/preferences'" in source
    assert "'X-CSRF-Token':csrfToken" in source
    assert 'el.dataset.themeChoice === value' in source
    assert "if(el.hasAttribute('title')) el.setAttribute('title',label)" in source
    assert "if(el.hasAttribute('aria-label')) el.setAttribute('aria-label',label)" in source


def test_settings_menu_uses_compact_footer_and_viewport_sized_panel():
    source = (ROOT / "templates/_nav.html").read_text(encoding="utf-8-sig")
    assert "max-height:min(82dvh,760px)" in source
    assert "max-height:min(78dvh,700px)" in source
    assert "position:fixed;left:50%;bottom:80px;transform:translateX(-50%)" in source
    assert "scrollbar-width:thin" in source
    assert "overflow-y:auto" in source
    assert "position:sticky;bottom:-8px" in source
    assert '<span class="language-divider" aria-hidden="true">|</span>' in source
    assert '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.3' in source
