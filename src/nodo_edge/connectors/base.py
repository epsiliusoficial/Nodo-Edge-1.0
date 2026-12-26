from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DeviceReading:
    device_id: str
    values: dict[str, float | int | str | bool]
    observed_at: str
    quality: str = "good"


class Connector(ABC):
    """Read-oriented connector contract. Actuation is deliberately outside MVP scope."""

    connector_id: str

    @abstractmethod
    def health(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def read(self, device_id: str) -> DeviceReading:
        raise NotImplementedError
