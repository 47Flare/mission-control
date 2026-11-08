"""Stable metadata DTOs exposed by the plugin API."""
from dataclasses import dataclass


@dataclass(frozen=True)
class ColumnMetadata:
    name: str
    data_type: str
    nullable: bool
    primary_key: bool


@dataclass(frozen=True)
class TableMetadata:
    name: str
    kind: str


def columns_from_provider(columns):
    return tuple(ColumnMetadata(
        name=item.name, data_type=item.type, nullable=item.nullable,
        primary_key=item.primary_key,
    ) for item in columns)
