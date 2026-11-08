"""Structured read requests; this API intentionally has no SQL text field."""
from dataclasses import dataclass
import re

from .sql_read_adapter import InvalidIdentifier, ResultLimitExceeded


_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")


@dataclass(frozen=True)
class ReadPageRequest:
    table: str
    columns: tuple[str, ...] | None = None
    offset: int = 0
    limit: int = 50

    def __post_init__(self):
        if not isinstance(self.table, str) or not _IDENTIFIER.fullmatch(self.table):
            raise InvalidIdentifier("invalid identifier")
        if type(self.offset) is not int or not 0 <= self.offset <= 1_000_000:
            raise ResultLimitExceeded("invalid page bounds")
        if type(self.limit) is not int or not 1 <= self.limit <= 200:
            raise ResultLimitExceeded("invalid page bounds")
        if self.columns is not None:
            if (type(self.columns) is not tuple or not 1 <= len(self.columns) <= 20
                    or any(not isinstance(item, str) or not _IDENTIFIER.fullmatch(item)
                           for item in self.columns)
                    or len(set(self.columns)) != len(self.columns)):
                raise InvalidIdentifier("invalid column selection")
