from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from types import SimpleNamespace

from core.phase_b_routes import _service_owner

ROOT = Path(__file__).resolve().parents[1]


def test_customer_and_package_templates_parse():
    env = Environment(loader=FileSystemLoader(ROOT / "templates"))
    for name in ("core_customers.html", "core_packages.html"):
        env.get_template(name)


def test_customer_accesses_use_reviewed_controls_and_keep_advanced_values_enabled():
    source = (ROOT / "templates/core_customers.html").read_text(encoding="utf-8-sig")
    assert 'name="capabilities" value="{{ permission.id }}"' in source
    assert 'id="advanced-permissions"' in source
    # Native details only hides its contents visually; it does not disable or
    # remove checked controls from the existing Core POST contract.
    details = source.split('id="advanced-permissions"', 1)[1].split("</details>", 1)[0]
    assert 'name="capabilities"' in details
    assert "disabled" not in details
    assert "grant" in source.lower()
    assert "Funcionalidade adicional" not in source


def test_core_features_are_not_commercial_package_options():
    source = (ROOT / "core/phase_b_routes.py").read_text(encoding="utf-8-sig")
    assert 'feature_rows = [row for row in feature_rows if not row["fundamental"]]' in source
    assert '"core.client_services":' in source and '"core.account_selection":' in source


def test_lab_service_filter_requires_explicit_description_metadata():
    source = (ROOT / "core/phase_b_routes.py").read_text(encoding="utf-8-sig")
    template = (ROOT / "templates/core_customers.html").read_text(encoding="utf-8-sig")
    assert 'text in explicit' in source
    assert 'id="show-lab-services"' in template
    assert 'data-laboratory=' in template and 'service_is_laboratory(s)' in template
    assert "service_key" not in source[source.index("def _service_is_laboratory"):source.index("def _safe_service_label")]


def test_access_helpers_name_module_and_resource_scope():
    source = (ROOT / "core/phase_b_routes.py").read_text(encoding="utf-8-sig")
    for phrase in ("Bases de dados", "Domínios", "SFTP", "Suporte", "Módulo proprietário"):
        assert phrase in source or phrase in (ROOT / "templates/core_customers.html").read_text(encoding="utf-8-sig")


def test_service_owner_accepts_catalog_plugin_records_and_rejects_invalid_keys():
    manager = SimpleNamespace(
        sources={"maily": SimpleNamespace(
            manifest=SimpleNamespace(services=("maily.email",)))},
        states={"maily": "enabled"})
    assert _service_owner(manager, "maily.email", [{"id": "maily"}]) == "maily"
    assert _service_owner(manager, "missing.service", [{"id": "maily"}]) is None
    assert _service_owner(manager, {"key": "maily.email"}, [{"id": "maily"}]) is None


def test_customer_page_renders_catalog_groups_and_advanced_controls_without_grant_mutation():
    import secrets
    import tempfile

    from core.administration import AdministrationStore
    from core.local_auth import LocalAuthStore
    from core.standalone import create_standalone_app, initialize_standalone_instance

    with tempfile.TemporaryDirectory(prefix="mc-admin-ux-02-") as temp:
        root = Path(temp) / "instance"
        initialize_standalone_instance(root)
        db = root / "standalone.sqlite3"
        auth = LocalAuthStore(db, rate_limit_key=b"synthetic-usability-test-rate-key-32x")
        actor = auth.bootstrap_admin("owner@example.test", "Synthetic-Usability-Test-Passphrase-2032!")
        store = AdministrationStore(db)
        app = create_standalone_app(root)
        app.config.update(TESTING=True)
        client = app.test_client()
        client.get("/dashboard/login")
        with client.session_transaction() as session:
            csrf = session["csrf"]
        client.post("/dashboard/login", data={"username":"owner@example.test",
            "password":"Synthetic-Usability-Test-Passphrase-2032!", "csrf":csrf})
        before = store.snapshot()["grants"]
        page = client.get("/dashboard/admin/core/customers")
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert "Avançado: permissões sem descrição para cliente" in html
        assert "Sites e alojamento" in html
        assert "Descrição em falta" not in html or "descrição em falta" in html
        assert "Funcionalidade adicional" not in html
        response = client.get("/dashboard/admin/core/packages")
        assert response.status_code == 200
        assert store.snapshot()["grants"] == before
