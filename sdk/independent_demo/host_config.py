"""Host-owned approval example; values are not loaded from plugin HTTP input."""
from core.plugin_sources import PluginDistributionSpec


def independent_demo_spec():
    return PluginDistributionSpec(
        name="independent-demo",
        distribution_name="47flare-independent-demo",
        entry_point_name="independent-demo",
        entry_point_value="flare_independent_plugin:create_plugin",
        module_name="flare_independent_plugin",
        manifest_path="flare_independent_plugin/manifest.json",
    )


def enabled_plugin_ids():
    """Explicit host decision; remove the ID to compose the plugin disabled."""
    return {"independent-demo"}
