"""Public port consumed by Activity and implemented by the trusted host."""
from collections.abc import Mapping, Sequence
from typing import Protocol


ActivityRow = Mapping[str, object]


class ActivityReadPort(Protocol):
    def read_page(
        self, kind: str, page: int, page_size: int
    ) -> tuple[Sequence[ActivityRow], int]: ...
