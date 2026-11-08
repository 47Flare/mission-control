"""Explicit, inert-by-default Ticker plugin configuration."""
from dataclasses import dataclass


@dataclass(frozen=True)
class TickerConfig:
    enabled: bool = False
    automatic_processing: bool = False
    automatic_delivery: bool = False
    workers_enabled: bool = False

    def __post_init__(self):
        if not self.enabled and (self.automatic_processing or self.automatic_delivery):
            raise ValueError('automatic features require an enabled plugin')
        if self.workers_enabled:
            raise ValueError('Ticker workers are not implemented')
