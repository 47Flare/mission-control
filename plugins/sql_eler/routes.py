"""Explicit route factory. Importing the plugin never registers a blueprint."""


def create_lab_blueprint(service, context_provider, *, enabled=False, name="sql_eler_lab"):
    if enabled is not True:
        raise ValueError("laboratory route activation must be explicit")
    from .lab_database_routes import create_lab_database_blueprint
    return create_lab_database_blueprint(
        service, context_provider, enabled=True, name=name,
    )
