# Copyright (C) 2026 Fortinet Inc. -- MIT License
from typing import Any

from connectors.core.connector import Connector, ConnectorError, get_logger

from .operations import check_health, operations

logger = get_logger("ssh-v2")


class SshV2(Connector):  # type: ignore[misc]
    """Connector base comes from the untyped FortiSOAR runtime; the subclass-ignore is intentional."""

    def execute(self, config: dict[str, Any], operation: str, params: dict[str, Any], **kwargs: Any) -> Any:
        func = operations.get(operation)
        if func is None:
            raise ConnectorError(f"Unsupported operation {operation!r}")
        logger.info("ssh-v2: %s", operation)
        return func(config, params or {})

    def check_health(self, config: dict[str, Any]) -> bool:
        return check_health(config)
