from __future__ import annotations

import json
import logging
import sys
from typing import Any

_logger = logging.getLogger("skeltoon.engine")
if not _logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(_handler)
    _logger.setLevel(logging.INFO)
    _logger.propagate = False


def log_step(
    *,
    scan_id: str,
    step: str,
    ms: int,
    product: str,
    asset_kind: str,
    severity: str | None = None,
    threat_seq: int | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Emit a single structured JSON log line without raw URLs, file bytes, or secrets."""
    payload: dict[str, Any] = {
        "scanId": scan_id,
        "step": step,
        "ms": ms,
        "product": product,
        "assetKind": asset_kind,
    }
    if threat_seq is not None:
        payload["threatSeq"] = threat_seq
    if severity is not None:
        payload["severity"] = severity
    if extra:
        payload.update(extra)
    _logger.info(json.dumps(payload, separators=(",", ":")))
