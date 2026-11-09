"""Optional legacy Dashboard interfaces grouped by maintenance boundary."""

from .catalogs import catalog_sources
from .monitoring import MonitoringReadPort, monitoring_source

__all__ = ["MonitoringReadPort", "catalog_sources", "monitoring_source"]
